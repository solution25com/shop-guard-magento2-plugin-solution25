<?php

declare(strict_types=1);

namespace Solution25\Guard25\IpBlocking;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Event\ManagerInterface as EventManager;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Brute-force protection: counts failed logins per IP address and blocks it at the limit.
 * Free: works without a guard25 license.
 */
class Blocker
{
    public const PERMANENT_UNTIL = '9999-12-31 23:59:59';
    public const PER_PAGE = 50;

    private const TABLE = 'guard25_ip';
    private const CACHE_PREFIX = 'guard25_ip_';
    private const CACHE_TAG = 'GUARD25_IP';
    private const CACHE_SECONDS = 60;
    private const SORTABLE = ['ip', 'attempts', 'last_attempt_at', 'blocked_at', 'blocked_until', 'hits'];

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly Settings $settings,
        private readonly ClientIp $clientIp,
        private readonly EventLog $eventLog,
        private readonly CacheInterface $cache,
        private readonly TimezoneInterface $timezone,
        private readonly EventManager $eventManager
    ) {
    }

    public function isAllowlisted(string $ip): bool
    {
        return IpRange::inRanges($ip, $this->settings->allowlist());
    }

    /**
     * Active block of the visitor, unless blocking is off or the address is allowlisted.
     *
     * @return array<string, mixed>|null
     */
    public function currentBlock(): ?array
    {
        if (!$this->settings->blockingEnabled()) {
            return null;
        }
        $ip = $this->clientIp->get();
        if ($ip === '' || $this->isAllowlisted($ip)) {
            return null;
        }

        return $this->activeBlock($ip);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function activeBlock(string $ip): ?array
    {
        $ip = IpRange::normalize($ip);
        if ($ip === '') {
            return null;
        }
        $key = self::CACHE_PREFIX . hash('sha256', $ip);
        $cached = $this->cache->load($key);
        if ($cached === false) {
            $connection = $this->resource->getConnection();
            $row = $connection->fetchRow(
                $connection->select()->from($this->table())->where('ip = ?', $ip)->where('blocked_until IS NOT NULL')
            );
            $cached = is_array($row) ? (string) json_encode($row) : 'none';
            $this->cache->save($cached, $key, [self::CACHE_TAG], self::CACHE_SECONDS);
        }
        $row = $cached === 'none' ? null : json_decode($cached, true);
        if (!is_array($row) || strtotime($row['blocked_until'] . ' UTC') <= time()) {
            return null;
        }

        return $row;
    }

    /**
     * Counts one failed login (or probe) of the visitor, or of $ip, and blocks the address at the limit.
     * The counter is not cleared by a successful login: anyone can log in to an account of their own, which
     * would otherwise reset it between guesses. It runs out with the time window instead.
     * An address that is already blocked keeps its block (a permanent manual block is never shortened).
     */
    public function recordFailure(string $username, string $channel, ?string $ip = null): void
    {
        $ip = $ip === null ? $this->clientIp->get() : IpRange::normalize($ip);
        if ($ip === '' || !$this->settings->blockingEnabled() || $this->isAllowlisted($ip)) {
            return;
        }
        $attempts = $this->countAttempt($ip, mb_substr($username, 0, 255), $channel);
        if ($attempts >= $this->settings->maxAttempts() && $this->activeBlock($ip) === null) {
            $this->block(
                $ip,
                $this->settings->durationMinutes(),
                $channel === 'probe' ? (string) __('%1 attack probes', $attempts) : (string) __('%1 failed logins', $attempts),
                'auto',
                $channel
            );
        }
    }

    /**
     * Blocks an address. $minutes <= 0 blocks permanently.
     */
    public function block(string $ip, int $minutes, string $reason, string $type = 'manual', string $channel = ''): bool
    {
        $ip = IpRange::normalize($ip);
        if ($ip === '') {
            return false;
        }
        $now = gmdate('Y-m-d H:i:s');
        $permanent = $minutes <= 0;
        $until = $permanent ? self::PERMANENT_UNTIL : gmdate('Y-m-d H:i:s', time() + $minutes * 60);
        $type = $type === 'auto' ? 'auto' : 'manual';
        $reason = mb_substr(trim(strip_tags($reason)), 0, 255);
        $this->resource->getConnection()->insertOnDuplicate(
            $this->table(),
            [
                'ip' => $ip, 'attempts' => 0, 'first_attempt_at' => null, 'blocked_at' => $now, 'blocked_until' => $until,
                'is_permanent' => (int) $permanent, 'block_type' => $type, 'reason' => $reason, 'hits' => 0, 'created_at' => $now,
            ],
            ['attempts', 'first_attempt_at', 'blocked_at', 'blocked_until', 'is_permanent', 'block_type', 'reason', 'hits']
        );
        $this->forget($ip);

        $untilText = $permanent ? (string) __('permanently') : (string) __('until %1', $this->formatUtc($until));
        if ($type === 'auto') {
            $this->eventLog->log(
                'ip_blocked',
                EventLog::HIGH,
                (string) __('Blocked %1 %2 after %3.', $ip, $untilText, $reason),
                ['target' => $ip, 'result' => $permanent ? 'permanent' : $until, 'source' => $channel],
                'guard25'
            );
        } else {
            $this->eventLog->log(
                'ip_blocked_manual',
                EventLog::MEDIUM,
                (string) __('Blocked %1 %2. Reason: %3', $ip, $untilText, $reason !== '' ? $reason : __('none given')),
                ['target' => $ip, 'result' => $permanent ? 'permanent' : $until]
            );
        }
        $this->changed();

        return true;
    }

    public function unblock(string $ip): bool
    {
        $ip = IpRange::normalize($ip);
        if ($ip === '') {
            return false;
        }
        $deleted = $this->resource->getConnection()->delete($this->table(), ['ip = ?' => $ip]);
        $this->forget($ip);
        if ($deleted > 0) {
            $this->eventLog->log('ip_unblocked', EventLog::MEDIUM, (string) __('Unblocked %1.', $ip), ['target' => $ip]);
        }

        if ($deleted > 0) {
            $this->changed();
        }

        return $deleted > 0;
    }

    /**
     * Removes every block and failure counter.
     */
    public function unblockAll(): int
    {
        $deleted = $this->resource->getConnection()->delete($this->table());
        $this->cache->clean([self::CACHE_TAG]);
        if ($deleted > 0) {
            $this->eventLog->log('ip_unblocked', EventLog::MEDIUM, (string) __('Unblocked all %1 IP addresses.', $deleted), ['count' => $deleted]);
        }

        if ($deleted > 0) {
            $this->changed();
        }

        return $deleted;
    }

    /**
     * Tells the firewall before Magento to rewrite its list of blocked addresses.
     */
    private function changed(): void
    {
        try {
            $this->eventManager->dispatch('guard25_ip_blocks_changed');
        } catch (\Throwable) {
            // The cron rewrites the firewall config anyway.
        }
    }

    /**
     * Counts one refused request of a blocked address.
     */
    public function addHit(string $ip, int $count = 1): void
    {
        try {
            $this->resource->getConnection()->update($this->table(), ['hits' => new \Zend_Db_Expr('hits + ' . max(1, $count))], ['ip = ?' => $ip]);
        } catch (\Throwable) {
            return;
        }
    }

    public function countActive(): int
    {
        $connection = $this->resource->getConnection();

        return (int) $connection->fetchOne(
            $connection->select()->from($this->table(), ['COUNT(*)'])->where('blocked_until > ?', gmdate('Y-m-d H:i:s'))
        );
    }

    /**
     * Entries for the Blocked IPs screen and the CLI.
     *
     * @param array{view?: string, search?: string, orderby?: string, order?: string, page?: int, per_page?: int} $args
     * @return array{items: list<array<string, mixed>>, total: int}
     */
    public function query(array $args = []): array
    {
        $connection = $this->resource->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        $select = $connection->select()->from($this->table());
        if (($args['view'] ?? 'blocked') === 'attempts') {
            $select->where('blocked_until IS NULL OR blocked_until <= ?', $now)->where('attempts > 0');
            $default = 'last_attempt_at';
        } else {
            $select->where('blocked_until > ?', $now);
            $default = 'blocked_at';
        }
        $search = trim((string) ($args['search'] ?? ''));
        if ($search !== '') {
            $select->where('ip LIKE ?', '%' . addcslashes(mb_substr($search, 0, 64), '%_\\') . '%');
        }
        $count = clone $select;
        $count->reset(\Magento\Framework\DB\Select::COLUMNS)->columns(['total' => new \Zend_Db_Expr('COUNT(*)')]);
        $orderBy = in_array($args['orderby'] ?? '', self::SORTABLE, true) ? (string) $args['orderby'] : $default;
        $order = strtoupper((string) ($args['order'] ?? '')) === 'ASC' ? 'ASC' : 'DESC';
        $perPage = max(1, min(500, (int) ($args['per_page'] ?? self::PER_PAGE)));
        $total = (int) $connection->fetchOne($count);
        // A page past the end shows the last page (as the pager does), not an empty list.
        $page = min(max(1, (int) ($args['page'] ?? 1)), max(1, (int) ceil($total / $perPage)));
        $select->order([$orderBy . ' ' . $order, 'entry_id ' . $order])->limit($perPage, ($page - 1) * $perPage);

        return ['items' => array_values($connection->fetchAll($select)), 'total' => $total];
    }

    /**
     * Deletes entries without an active block and without failures or blocks in the last $days days.
     */
    public function purgeStale(int $days): int
    {
        $limit = gmdate('Y-m-d H:i:s', time() - max(1, $days) * 86400);

        return (int) $this->resource->getConnection()->delete($this->table(), [
            '(blocked_until IS NULL OR blocked_until <= ?)' => gmdate('Y-m-d H:i:s'),
            '(last_attempt_at IS NULL OR last_attempt_at < ?)' => $limit,
            '(blocked_at IS NULL OR blocked_at < ?)' => $limit,
        ]);
    }

    /**
     * Text shown to a blocked visitor.
     *
     * @param array<string, mixed> $block
     */
    public function message(array $block): string
    {
        $message = ($block['channel'] ?? '') === 'probe' && ($block['block_type'] ?? '') === 'auto'
            ? (string) __('ACCESS DENIED. Your IP address %1 has been blocked after repeated attack attempts. This incident has been logged.', (string) $block['ip'])
            : (string) __(
                'ACCESS DENIED. Your IP address %1 has been blocked after repeated failed login attempts. This incident has been logged.',
                (string) $block['ip']
            );
        if ((int) $block['is_permanent'] === 1) {
            return $message . ' ' . __('This block is permanent.');
        }

        return $message . ' ' . __('The block ends on %1.', $this->formatUtc((string) $block['blocked_until']));
    }

    public function formatUtc(?string $utc): string
    {
        if ($utc === null || $utc === '') {
            return '';
        }
        if ($utc === self::PERMANENT_UNTIL) {
            return (string) __('Never');
        }
        try {
            return $this->timezone->formatDateTime(
                new \DateTimeImmutable($utc, new \DateTimeZone('UTC')),
                \IntlDateFormatter::MEDIUM,
                \IntlDateFormatter::SHORT
            );
        } catch (\Throwable) {
            return $utc;
        }
    }

    /**
     * Adds one failure in one statement and returns the count of the current window; the window restarts
     * when its first failure is older than the "count failed logins over" setting.
     */
    private function countAttempt(string $ip, string $username, string $channel): int
    {
        $connection = $this->resource->getConnection();
        $table = $this->table();
        $now = gmdate('Y-m-d H:i:s');
        $cutoff = gmdate('Y-m-d H:i:s', time() - $this->settings->windowMinutes() * 60);
        // MySQL evaluates the assignments left to right, so both IF()s still see the old first_attempt_at.
        $connection->query(
            'INSERT INTO ' . $connection->quoteIdentifier($table)
            . ' (ip, attempts, first_attempt_at, last_attempt_at, last_username, channel, created_at)'
            . ' VALUES (:ip, 1, :n1, :n2, :u1, :c1, :n3)'
            . ' ON DUPLICATE KEY UPDATE'
            . ' attempts = IF(first_attempt_at IS NULL OR first_attempt_at < :k1, 1, attempts + 1),'
            . ' first_attempt_at = IF(first_attempt_at IS NULL OR first_attempt_at < :k2, :n4, first_attempt_at),'
            . ' last_attempt_at = :n5, last_username = :u2, channel = :c2',
            [
                'ip' => $ip, 'n1' => $now, 'n2' => $now, 'n3' => $now, 'n4' => $now, 'n5' => $now,
                'u1' => $username, 'u2' => $username, 'c1' => $channel, 'c2' => $channel, 'k1' => $cutoff, 'k2' => $cutoff,
            ]
        );

        return (int) $connection->fetchOne($connection->select()->from($table, ['attempts'])->where('ip = ?', $ip));
    }

    private function forget(string $ip): void
    {
        $this->cache->remove(self::CACHE_PREFIX . hash('sha256', $ip));
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
