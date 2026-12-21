<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Solution25\Guard25\Passwords\LeakedPasswords;
use Solution25\Guard25\Scan\Findings;
use Solution25\Guard25\Scan\Scanner;
use Solution25\Guard25\TwoFactor\Status as TwoFactorStatus;

/**
 * Security reports: once a day the shop sends its figures of the day to guard25 cloud
 * (POST /v1/reports/snapshot), which emails a weekly report to the alert recipients. Only counts, no personal
 * data; a figure guard25 cannot work out here is left out.
 *
 * The cron job runs hourly and sends once per shop day, so a failed send is tried again an hour later.
 */
class SecurityReports
{
    public const STATE_KEY = 'security_report';
    private const MAX = 1000000000;
    private const EVENTS = 'guard25_event';

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services,
        private readonly StateStore $store,
        private readonly ResourceConnection $resource,
        private readonly TimezoneInterface $timezone,
        private readonly TwoFactorStatus $twoFactor,
        private readonly Findings $findings,
        private readonly Scanner $scanner,
        private readonly LeakedPasswords $leaked
    ) {
    }

    /**
     * Sends today's figures unless they were sent today. Returns null on success or when nothing was due,
     * else an error message.
     */
    public function sendIfDue(bool $force = false): ?string
    {
        if (!$this->cloud->isLicensed() || !$this->cloud->has('security_reports')) {
            return null;
        }
        $day = $this->today();
        if (!$force && (($this->last()['day'] ?? '') === $day || $this->services->waiting('security_reports'))) {
            return null;
        }
        $metrics = $this->metrics();
        $response = $this->services->call('security_reports', '/v1/reports/snapshot', ['day' => $day, 'metrics' => $metrics]);
        if (!in_array($response['status'], [200, 204], true)) {
            $this->services->failed('security_reports', $response);

            return $response['status'] < 0
                ? (string) __('Security reports are not available right now (no license, or paused after an error).')
                : (string) Cloud::errorMessage(Cloud::errorCode($response));
        }
        $this->services->succeeded('security_reports');
        $this->store->set(self::STATE_KEY, ['day' => $day, 'sent_at' => time(), 'metrics' => $metrics]);

        return null;
    }

    /**
     * @return array<string, mixed>
     */
    public function last(): array
    {
        return $this->store->get(self::STATE_KEY);
    }

    /**
     * The figures of the last 24 hours (and the current state), as the service names them.
     *
     * @return array<string, int>
     */
    public function metrics(): array
    {
        $since = gmdate('Y-m-d H:i:s', time() - 86400);
        $failed = $this->failedLogins($since);
        $metrics = [
            'failed_admin_logins' => $failed['admin'],
            'failed_customer_logins' => $failed['customer'],
            'blocked_ips' => $this->countEvents(['ip_blocked', 'ip_blocked_manual'], $since),
        ];

        $admins = array_filter($this->twoFactor->users(), static fn (array $user): bool => $user['is_active']);
        $metrics['admins'] = count($admins);
        if ($this->twoFactor->moduleEnabled()) {
            $metrics['admins_without_2fa'] = count(array_filter($admins, static fn (array $user): bool => $user['status'] !== 'on'));
        }

        if ($this->scanner->available()) {
            $counts = $this->findings->counts();
            $metrics['open_findings_critical'] = $counts['critical'];
            $metrics['open_findings_high'] = $counts['high'];
            $metrics['open_findings_medium'] = $counts['medium'];
            $last = $this->scanner->last();
            if ($last !== null) {
                $metrics['scan_age_hours'] = intdiv(max(0, time() - (int) $last['finished']), 3600);
            }
            $metrics['weak_passwords'] = count($this->findings->query(Findings::OPEN, 500, 'passwords'));
        }
        if ($this->cloud->has('leaked_passwords')) {
            $metrics['leaked_passwords'] = $this->leaked->countFlagged(LeakedPasswords::ADMIN)
                + $this->leaked->countFlagged(LeakedPasswords::CUSTOMER);
        }

        return array_map(static fn ($value): int => min(self::MAX, max(0, (int) $value)), $metrics);
    }

    private function today(): string
    {
        return $this->timezone->date()->format('Y-m-d');
    }

    /**
     * @return array{admin: int, customer: int}
     */
    private function failedLogins(string $since): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchCol(
            $connection->select()->from($this->resource->getTableName(self::EVENTS), ['context'])
                ->where('event_type = ?', 'login_failed')
                ->where('created_at >= ?', $since)
        );
        $counts = ['admin' => 0, 'customer' => 0];
        foreach ($rows as $json) {
            $context = json_decode((string) $json, true);
            $counts[self::isCustomerFailure(is_array($context) ? $context : []) ? 'customer' : 'admin']++;
        }

        return $counts;
    }

    /**
     * Customer login failures carry role "customer". Older entries have none: then the channel tells
     * (storefront and GraphQL are customers'; the REST API served both, counted as admin).
     *
     * @param array<string, mixed> $context
     */
    public static function isCustomerFailure(array $context): bool
    {
        $role = (string) ($context['role'] ?? '');
        if ($role !== '') {
            return $role === 'customer';
        }

        return in_array((string) ($context['source'] ?? ''), ['storefront', 'graphql'], true);
    }

    /**
     * @param list<string> $types
     */
    private function countEvents(array $types, string $since): int
    {
        $connection = $this->resource->getConnection();

        return (int) $connection->fetchOne(
            $connection->select()->from($this->resource->getTableName(self::EVENTS), ['n' => 'COUNT(*)'])
                ->where('event_type IN (?)', $types)
                ->where('created_at >= ?', $since)
        );
    }
}
