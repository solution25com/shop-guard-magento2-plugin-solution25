<?php

declare(strict_types=1);

namespace Solution25\Guard25\TwoFactor;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Module\Manager as ModuleManager;
use Magento\TwoFactorAuth\Api\TfaInterface;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Two-factor login status of the admin accounts, built on Magento_TwoFactorAuth. Every call works when
 * that module is switched off: Magento's 2FA services are proxies and are only touched when it is on.
 */
class Status
{
    public const MODULE = 'Magento_TwoFactorAuth';

    public function __construct(
        private readonly ModuleManager $moduleManager,
        private readonly ResourceConnection $resource,
        private readonly TfaInterface $tfa,
        private readonly RecoveryCodes $recoveryCodes,
        private readonly WrongCodes $wrongCodes,
        private readonly EventLog $eventLog
    ) {
    }

    public function moduleEnabled(): bool
    {
        return $this->moduleManager->isEnabled(self::MODULE);
    }

    /**
     * Names of the methods every admin must set up (Google Authenticator = any authenticator app).
     *
     * @return list<string>
     */
    public function forcedProviders(): array
    {
        if (!$this->moduleEnabled()) {
            return [];
        }
        try {
            return array_values(array_map(static fn ($provider): string => (string) $provider->getName(), $this->tfa->getForcedProviders()));
        } catch (\Throwable) {
            return [];
        }
    }

    /**
     * Admin accounts with their two-factor status: on, not_set_up or off (module switched off).
     *
     * @return list<array{user_id: int, username: string, name: string, email: string, is_active: bool, status: string, missing: list<string>, recovery: int, locked: bool, paused: bool}>
     */
    public function users(): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('admin_user'), ['user_id', 'username', 'firstname', 'lastname', 'email', 'is_active', 'lock_expires'])
                ->order('username ASC')
                ->limit(500)
        );
        $counts = $this->recoveryCodes->counts();
        $enabled = $this->moduleEnabled();
        $methodChosen = $enabled && $this->forcedProviders() !== [];
        $users = [];
        foreach ($rows as $row) {
            $userId = (int) $row['user_id'];
            $missing = [];
            $status = 'off';
            if ($enabled) {
                try {
                    $missing = array_values(array_map(static fn ($p): string => (string) $p->getName(), $this->tfa->getProvidersToActivate($userId)));
                    $status = $methodChosen && $missing === [] ? 'on' : 'not_set_up';
                } catch (\Throwable) {
                    $status = 'not_set_up';
                }
            }
            $users[] = [
                'user_id' => $userId,
                'username' => (string) $row['username'],
                'name' => trim($row['firstname'] . ' ' . $row['lastname']),
                'email' => (string) $row['email'],
                'is_active' => (int) $row['is_active'] === 1,
                'status' => $status,
                'missing' => $missing,
                'recovery' => $counts[$userId] ?? 0,
                'locked' => $row['lock_expires'] !== null && strtotime((string) $row['lock_expires'] . ' UTC') > time(),
                'paused' => $this->wrongCodes->isPaused($userId),
            ];
        }

        return $users;
    }

    /**
     * @return array{user_id: int, username: string, name: string, email: string, is_active: bool, status: string, missing: list<string>, recovery: int, locked: bool, paused: bool}|null
     */
    public function user(int $userId): ?array
    {
        foreach ($this->users() as $user) {
            if ($user['user_id'] === $userId) {
                return $user;
            }
        }

        return null;
    }

    /**
     * Active admin accounts that have not set up two-factor login yet.
     *
     * @return list<array{user_id: int, username: string, name: string, email: string, is_active: bool, status: string, missing: list<string>, recovery: int, locked: bool, paused: bool}>
     */
    public function missing(): array
    {
        return array_values(array_filter($this->users(), static fn (array $u): bool => $u['is_active'] && $u['status'] === 'not_set_up'));
    }

    /**
     * Removes two-factor login from an account: it sets it up again at its next login.
     *
     * @param string $by 'admin' or 'cli'
     */
    public function reset(int $userId, string $username, string $by): bool
    {
        if (!$this->moduleEnabled()) {
            return false;
        }
        foreach ($this->tfa->getUserProviders($userId) as $provider) {
            try {
                $this->tfa->resetProviderConfig($userId, (string) $provider->getCode());
            } catch (\Throwable) {
                // A method the account cannot use has nothing to reset.
            }
        }
        $this->recoveryCodes->delete($userId);
        $this->wrongCodes->clear($userId);
        $this->eventLog->log(
            'twofa_reset',
            EventLog::HIGH,
            $by === 'cli'
                ? (string) __('Two-factor login of %1 was removed from the command line.', $username)
                : (string) __('Two-factor login of %1 was removed.', $username),
            ['target' => $username, 'source' => $by]
        );

        return true;
    }
}
