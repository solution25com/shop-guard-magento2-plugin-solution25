<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cron;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\Notifications\Alerts;
use Solution25\Guard25\Passwords\LeakedPasswords;

/**
 * Daily: deletes activity log entries older than guard25/log/retention_days (7 to 365, default 90) and
 * IP entries without a block or failed login in the last 30 days.
 */
class LogRetention
{
    public const CONFIG_PATH = 'guard25/log/retention_days';
    public const DEFAULT_DAYS = 90;

    public function __construct(
        private readonly EventLog $eventLog,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly Blocker $blocker,
        private readonly LeakedPasswords $leaked,
        private readonly Alerts $alerts
    ) {
    }

    public function execute(): void
    {
        $this->eventLog->purgeOlderThan(self::days($this->scopeConfig->getValue(self::CONFIG_PATH)));
        $this->blocker->purgeStale(30);
        $this->leaked->purgeOrphans();
        $this->alerts->purge();
    }

    public static function days(mixed $value): int
    {
        $days = is_numeric($value) ? (int) $value : self::DEFAULT_DAYS;

        return min(365, max(7, $days));
    }
}
