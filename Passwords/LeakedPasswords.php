<?php

declare(strict_types=1);

namespace Solution25\Guard25\Passwords;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Exception\InputException;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Settings;

/**
 * Leaked password protection, as in guard25 for WooCommerce:
 *  - a new password found in data breaches is refused (admin and customer);
 *  - at login the current password is checked (at most once a day while it is unchanged) and the
 *    account is flagged: administrators must change it before they can use the admin, customers are warned.
 * When guard25 cloud cannot answer, passwords are allowed (fail open). Only an HMAC of the stored
 * password hash is kept, to know whether the password changed since the last check.
 */
class LeakedPasswords
{
    public const ADMIN = 'admin';
    public const CUSTOMER = 'customer';
    private const TABLE = 'guard25_password_check';
    private const RECHECK_SECONDS = 86400;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Settings $settings,
        private readonly PasswordRange $range,
        private readonly ResourceConnection $resource,
        private readonly EncryptorInterface $encryptor,
        private readonly EventLog $eventLog
    ) {
    }

    public function enabled(string $type = self::ADMIN): bool
    {
        if (!$this->cloud->has('leaked_passwords')) {
            return false;
        }

        return $type === self::CUSTOMER ? $this->settings->leakedCustomerPasswords() : $this->settings->leakedPasswords();
    }

    /**
     * Refuses a new password that appears in data breaches.
     *
     * @throws InputException
     */
    public function assertNotLeaked(#[\SensitiveParameter] string $password, string $type, string $where, ?int $userId = null): void
    {
        if (!$this->enabled($type)) {
            return;
        }
        $count = $this->range->timesSeen($password);
        if (!$count) {
            return;
        }
        $this->eventLog->log(
            'leaked_password_rejected',
            EventLog::LOW,
            (string) __('A password found %1 times in data breaches was refused (%2).', number_format($count), $where),
            ['count' => $count, 'source' => $where, 'role' => $type],
            null,
            $type === self::ADMIN ? $userId : null
        );

        throw new InputException(self::rejectionMessage($count));
    }

    /**
     * Checks an account's current password after a successful login and sets or clears the flag.
     *
     * @return int|null times found, or null when unknown (feature off, service unavailable)
     */
    public function evaluate(string $type, int $userId, string $name, string $passwordHash, #[\SensitiveParameter] string $password): ?int
    {
        if ($userId <= 0 || $password === '' || !$this->enabled($type)) {
            return null;
        }
        $fingerprint = $this->fingerprint($passwordHash);
        $row = $this->row($type, $userId);
        $cached = $row !== null && hash_equals((string) $row['fingerprint'], $fingerprint)
            && time() - (int) $row['checked_at'] < self::RECHECK_SECONDS;
        if ($cached) {
            $count = (int) $row['times_found'];
        } else {
            $count = $this->range->timesSeen($password);
            if ($count === null) {
                return null;
            }
        }
        $wasFlagged = $row !== null && $row['flagged_at'] !== null;
        $this->resource->getConnection()->insertOnDuplicate($this->table(), [
            'user_type' => $type,
            'user_id' => $userId,
            'fingerprint' => $fingerprint,
            'checked_at' => $cached ? (int) $row['checked_at'] : time(),
            'times_found' => $count,
            'flagged_at' => $count > 0 ? ($wasFlagged ? $row['flagged_at'] : gmdate('Y-m-d H:i:s')) : null,
        ], ['fingerprint', 'checked_at', 'times_found', 'flagged_at']);

        if ($count > 0 && !$wasFlagged) {
            $this->eventLog->log(
                'leaked_password_login',
                $type === self::ADMIN ? EventLog::CRITICAL : EventLog::MEDIUM,
                $type === self::ADMIN
                    ? (string) __('Administrator %1 uses a password found %2 times in data breaches. The admin is locked for this account until the password is changed.', $name, number_format($count))
                    : (string) __('Customer %1 uses a password found %2 times in data breaches.', $name, number_format($count)),
                ['target' => $name, 'count' => $count, 'role' => $type],
                $type === self::ADMIN ? $name : null,
                $type === self::ADMIN ? $userId : null
            );
        } elseif ($count === 0 && $wasFlagged) {
            $this->logChanged($type, $userId, $name);
        }

        return $count;
    }

    /**
     * The password was replaced: forget the last check (the next login checks the new one).
     */
    public function passwordChanged(string $type, int $userId, string $name): void
    {
        $row = $this->row($type, $userId);
        if ($row === null) {
            return;
        }
        $this->resource->getConnection()->delete($this->table(), ['user_type = ?' => $type, 'user_id = ?' => $userId]);
        if ($row['flagged_at'] !== null) {
            $this->logChanged($type, $userId, $name);
        }
    }

    /**
     * @return array{times_found: int, flagged_at: string}|null
     */
    public function flag(string $type, int $userId): ?array
    {
        $row = $this->row($type, $userId);

        return $row === null || $row['flagged_at'] === null
            ? null
            : ['times_found' => (int) $row['times_found'], 'flagged_at' => (string) $row['flagged_at']];
    }

    /**
     * An administrator with a leaked password cannot use the admin until it is changed.
     */
    public function mustChange(int $adminId): bool
    {
        return $this->enabled(self::ADMIN) && $this->flag(self::ADMIN, $adminId) !== null;
    }

    /**
     * Flagged accounts, newest first: id, name, times_found, flagged_at.
     *
     * @return list<array{id: int, name: string, times_found: int, flagged_at: string}>
     */
    public function flagged(string $type, int $limit = 20): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from(['c' => $this->table()], ['id' => 'user_id', 'times_found', 'flagged_at'])
            ->where('c.user_type = ?', $type)
            ->where('c.flagged_at IS NOT NULL')
            ->order('c.flagged_at DESC')
            ->limit(max(1, min($limit, 500)));
        if ($type === self::ADMIN) {
            $select->join(['u' => $this->resource->getTableName('admin_user')], 'u.user_id = c.user_id', ['name' => 'username']);
        } else {
            $select->join(['u' => $this->resource->getTableName('customer_entity')], 'u.entity_id = c.user_id', ['name' => 'email']);
        }

        return array_map(static fn (array $row): array => [
            'id' => (int) $row['id'],
            'name' => (string) $row['name'],
            'times_found' => (int) $row['times_found'],
            'flagged_at' => (string) $row['flagged_at'],
        ], $connection->fetchAll($select));
    }

    public function countFlagged(string $type): int
    {
        $connection = $this->resource->getConnection();

        return (int) $connection->fetchOne(
            $connection->select()->from($this->table(), ['COUNT(*)'])->where('user_type = ?', $type)->where('flagged_at IS NOT NULL')
        );
    }

    /**
     * Removes the checks of deleted administrators and customers.
     */
    public function purgeOrphans(): int
    {
        $connection = $this->resource->getConnection();
        $deleted = 0;
        foreach ([self::ADMIN => ['admin_user', 'user_id'], self::CUSTOMER => ['customer_entity', 'entity_id']] as $type => [$table, $key]) {
            $existing = $connection->select()->from($this->resource->getTableName($table), [$key]);
            $deleted += $connection->delete($this->table(), [
                'user_type = ?' => $type,
                'user_id NOT IN (?)' => new \Zend_Db_Expr((string) $existing),
            ]);
        }

        return $deleted;
    }

    public static function rejectionMessage(int $count): \Magento\Framework\Phrase
    {
        return __(
            'This password is compromised: it appears %1 times in leaked password lists, and attackers try these first. Choose a different password.',
            number_format($count)
        );
    }

    public static function alertText(int $count): \Magento\Framework\Phrase
    {
        return __(
            'Your password appears %1 times in leaked password lists, so attackers can guess it. Change it now and do not use it anywhere else.',
            number_format($count)
        );
    }

    private function logChanged(string $type, int $userId, string $name): void
    {
        $this->eventLog->log(
            'leaked_password_changed',
            EventLog::INFO,
            (string) __('%1 replaced a leaked password.', $name),
            ['target' => $name, 'role' => $type],
            $type === self::ADMIN ? $name : null,
            $type === self::ADMIN ? $userId : null
        );
    }

    private function fingerprint(string $passwordHash): string
    {
        return substr(hash('sha256', $this->encryptor->hash('guard25-password-check|' . $passwordHash)), 0, 64);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function row(string $type, int $userId): ?array
    {
        $connection = $this->resource->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->table())->where('user_type = ?', $type)->where('user_id = ?', $userId)
        );

        return is_array($row) ? $row : null;
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
