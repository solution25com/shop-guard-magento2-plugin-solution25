<?php

declare(strict_types=1);

namespace Solution25\Guard25\EventLog;

use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Event\ManagerInterface as EventManager;
use Magento\Framework\HTTP\Header;
use Magento\Framework\Phrase;
use Psr\Log\LoggerInterface;
use Solution25\Guard25\IpBlocking\ClientIp;

/**
 * guard25 activity log (guard25_event). Records only allowlisted context keys, never secrets.
 */
class EventLog
{
    public const INFO = 'info';
    public const LOW = 'low';
    public const MEDIUM = 'medium';
    public const HIGH = 'high';
    public const CRITICAL = 'critical';

    public const PER_PAGE = 50;

    private const TABLE = 'guard25_event';
    private const SEVERITIES = [self::INFO, self::LOW, self::MEDIUM, self::HIGH, self::CRITICAL];
    private const CONTEXT_KEYS = [
        'actor', 'target', 'role', 'setting', 'scope', 'extension', 'module', 'package', 'client_ip', 'severity',
        'count', 'result', 'feature', 'status', 'code', 'plan', 'old_value', 'new_value', 'source', 'user_agent',
        'version', 'advisory', 'cve', 'fixed_in', 'link', 'scan', 'critical', 'high', 'medium', 'low', 'new', 'item',
        'keys', 'off', 'action', 'minutes', 'until',
    ];
    private const SORTABLE = ['created_at', 'severity', 'event_type', 'username', 'ip'];

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly AuthSession $authSession,
        private readonly ClientIp $clientIp,
        private readonly Header $header,
        private readonly LoggerInterface $logger,
        private readonly EventManager $eventManager
    ) {
    }

    /**
     * Severity labels, lowest first.
     *
     * @return array<string, Phrase>
     */
    public static function severities(): array
    {
        return [
            self::INFO => __('Info'),
            self::LOW => __('Low'),
            self::MEDIUM => __('Medium'),
            self::HIGH => __('High'),
            self::CRITICAL => __('Critical'),
        ];
    }

    /**
     * Event type labels.
     *
     * @return array<string, Phrase>
     */
    public static function eventTypes(): array
    {
        return [
            'login_success' => __('Admin login'),
            'login_failed' => __('Failed login'),
            'ip_blocked' => __('IP blocked automatically'),
            'ip_blocked_manual' => __('IP blocked manually'),
            'ip_unblocked' => __('IP unblocked'),
            'settings_changed' => __('guard25 settings changed'),
            'twofa_failed' => __('Wrong two-factor code'),
            'twofa_paused' => __('Two-factor codes paused'),
            'twofa_recovery_used' => __('Recovery code used'),
            'twofa_codes_created' => __('Recovery codes created'),
            'twofa_reset' => __('Two-factor login removed'),
            'firewall_changed' => __('Firewall switched on or off'),
            'firewall_blocked' => __('Firewall stopped requests'),
            'leaked_password_rejected' => __('Leaked password refused'),
            'leaked_password_login' => __('Leaked password in use'),
            'leaked_password_changed' => __('Leaked password replaced'),
            'weak_password_found' => __('Guessable admin password'),
            'scan_finished' => __('Security scan finished'),
            'scan_finding_ignored' => __('Scan finding ignored'),
            'scan_finding_restored' => __('Scan finding restored'),
            'vulnerability_found' => __('Known vulnerability'),
            'new_ip_login' => __('Login from a new IP address'),
            'admin_created' => __('Administrator created'),
            'admin_changed' => __('Administrator changed'),
            'admin_deleted' => __('Administrator deleted'),
            'role_changed' => __('Admin role of a user changed'),
            'password_changed' => __('Password changed'),
            'role_saved' => __('Admin role created or renamed'),
            'role_deleted' => __('Admin role deleted'),
            'role_permissions_changed' => __('Admin role permissions changed'),
            'integration_changed' => __('API integration created or changed'),
            'integration_deleted' => __('API integration deleted'),
            'admin_token_issued' => __('Admin API token issued'),
            'config_changed' => __('Setting changed'),
            'theme_switched' => __('Theme switched'),
            'module_enabled' => __('Module enabled'),
            'module_disabled' => __('Module disabled'),
            'module_added' => __('Module added'),
            'module_removed' => __('Module removed'),
            'package_changed' => __('Composer package installed, updated or removed'),
            'cloud_connected' => __('License installed'),
            'cloud_disconnected' => __('License disconnected'),
            'license_replaced' => __('License replaced'),
            'license_status_changed' => __('License status changed'),
            'cloud_service_failed' => __('guard25 cloud service unavailable'),
            'offsite_event_refused' => __('Event refused by guard25 cloud'),
            'lock_changed' => __('Configuration lock changed'),
            'lock_blocked' => __('Change refused by the configuration lock'),
            'alert_failed' => __('Email alert not sent'),
        ];
    }

    /**
     * @param array<string, scalar|null> $context
     */
    public function log(
        string $type,
        string $severity,
        string $message,
        array $context = [],
        ?string $actor = null,
        ?int $userId = null
    ): int {
        if (preg_match('/^[a-z0-9_.]{1,100}$/', $type) !== 1) {
            return 0;
        }
        $severity = in_array($severity, self::SEVERITIES, true) ? $severity : self::LOW;
        $user = $this->currentUser();
        if ($userId !== null) {
            $user['id'] = $userId;
        }
        if (PHP_SAPI === 'cli') {
            $context['source'] = 'cli';
        } elseif (!isset($context['user_agent'])) {
            $context['user_agent'] = $this->userAgent();
        }
        $context = array_intersect_key($context, array_flip(self::CONTEXT_KEYS));
        $context = array_map(
            static fn ($value) => is_string($value) ? mb_substr($value, 0, 2000) : $value,
            array_filter($context, static fn ($value) => $value !== null && $value !== '' && is_scalar($value))
        );
        $row = [
            'event_type' => $type,
            'severity' => $severity,
            'message' => mb_substr($message, 0, 1000),
            'user_id' => $user['id'],
            'username' => mb_substr($actor ?? $user['name'], 0, 255),
            'ip' => $this->clientIp(),
            'context' => $context === [] ? null : json_encode($context, JSON_UNESCAPED_SLASHES),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ];
        try {
            $connection = $this->resource->getConnection();
            $connection->insert($this->table(), $row);
            $id = (int) $connection->lastInsertId($this->table());
        } catch (\Throwable $exception) {
            $this->logger->warning('guard25: activity log write failed', ['exception' => $exception->getMessage()]);

            return 0;
        }
        try {
            // Email alerts and the off-site copy listen here; they never stop the caller.
            $this->eventManager->dispatch('guard25_event_logged', ['log_event' => ['id' => $id] + $row + ['data' => $context]]);
        } catch (\Throwable $exception) {
            $this->logger->warning('guard25: event listener failed', ['exception' => $exception->getMessage()]);
        }

        return $id;
    }

    /**
     * Events for the activity log screen.
     *
     * @param array{severity?: string, event_type?: string, ip?: string, search?: string, orderby?: string, order?: string, page?: int, per_page?: int} $filters
     * @return array{items: list<array<string, mixed>>, total: int}
     */
    public function query(array $filters = []): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()->from($this->table());
        $severity = (string) ($filters['severity'] ?? '');
        if (in_array($severity, self::SEVERITIES, true)) {
            $select->where('severity = ?', $severity);
        }
        $type = (string) ($filters['event_type'] ?? '');
        if ($type !== '' && preg_match('/^[a-z0-9_.]{1,100}$/', $type) === 1) {
            $select->where('event_type = ?', $type);
        }
        $ip = (string) ($filters['ip'] ?? '');
        if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            $select->where('ip = ?', $ip);
        }
        $search = trim((string) ($filters['search'] ?? ''));
        if ($search !== '') {
            $like = '%' . addcslashes(mb_substr($search, 0, 200), '%_\\') . '%';
            $select->where(
                '(' . implode(' OR ', [
                    $connection->quoteInto('message LIKE ?', $like),
                    $connection->quoteInto('username LIKE ?', $like),
                    $connection->quoteInto('ip LIKE ?', $like),
                ]) . ')'
            );
        }

        try {
            $count = clone $select;
            $count->reset(\Magento\Framework\DB\Select::COLUMNS)->columns(['total' => new \Zend_Db_Expr('COUNT(*)')]);
            $total = (int) $connection->fetchOne($count);

            $orderBy = in_array($filters['orderby'] ?? '', self::SORTABLE, true) ? (string) $filters['orderby'] : 'created_at';
            $order = strtoupper((string) ($filters['order'] ?? '')) === 'ASC' ? 'ASC' : 'DESC';
            $perPage = max(1, min(200, (int) ($filters['per_page'] ?? self::PER_PAGE)));
            // A page past the end shows the last page (as the pager does), not an empty list.
            $page = min(max(1, (int) ($filters['page'] ?? 1)), max(1, (int) ceil($total / $perPage)));
            // Severity sorts by rank (info < low < medium < high < critical), not alphabetically.
            $sort = $orderBy === 'severity'
                ? new \Zend_Db_Expr($connection->quoteInto('FIELD(severity, ?)', self::SEVERITIES) . ' ' . $order)
                : $orderBy . ' ' . $order;
            $select->order([$sort, 'event_id ' . $order])->limit($perPage, ($page - 1) * $perPage);

            return ['items' => array_values($connection->fetchAll($select)), 'total' => $total];
        } catch (\Throwable $exception) {
            $this->logger->warning('guard25: activity log read failed', ['exception' => $exception->getMessage()]);

            return ['items' => [], 'total' => 0];
        }
    }

    public function countRecent(string $type, int $seconds): int
    {
        try {
            $connection = $this->resource->getConnection();

            return (int) $connection->fetchOne(
                $connection->select()
                    ->from($this->table(), ['COUNT(*)'])
                    ->where('event_type = ?', $type)
                    ->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds))
            );
        } catch (\Throwable) {
            return 0;
        }
    }

    /**
     * Deletes entries older than the given number of days.
     */
    public function purgeOlderThan(int $days): int
    {
        return (int) $this->resource->getConnection()->delete(
            $this->table(),
            ['created_at < ?' => gmdate('Y-m-d H:i:s', time() - max(1, $days) * 86400)]
        );
    }

    /**
     * @return array{id: int|null, name: string}
     */
    private function currentUser(): array
    {
        if (PHP_SAPI === 'cli') {
            return ['id' => null, 'name' => 'CLI'];
        }
        try {
            $user = $this->authSession->getUser();
        } catch (\Throwable) {
            $user = null;
        }
        if ($user === null || !$user->getId()) {
            return ['id' => null, 'name' => ''];
        }

        return ['id' => (int) $user->getId(), 'name' => (string) $user->getUserName()];
    }

    private function clientIp(): string
    {
        try {
            return $this->clientIp->get();
        } catch (\Throwable) {
            return '';
        }
    }

    private function userAgent(): string
    {
        $agent = (string) $this->header->getHttpUserAgent(false);

        return mb_substr(preg_replace('/[\x00-\x1F\x7F]/', '', $agent) ?? '', 0, 255);
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
