<?php

declare(strict_types=1);

namespace Solution25\Guard25\Notifications;

use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Magento\Framework\Translate\Inline\StateInterface as InlineTranslation;
use Psr\Log\LoggerInterface;
use Solution25\Guard25\Cloud\CheckInFields;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\InstallationId;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Settings;
use Solution25\Guard25\Scan\Findings;
use Solution25\Guard25\Scan\Scanner;

/**
 * Email notifications, as in guard25 for WordPress:
 * - Security alerts to the alert recipients (serious events, the weekly summary, the test email): guard25 cloud
 *   sends them (POST /v1/alerts) and holds back repeats of the same kind within the cooldown. Needs a plan with
 *   email alerts.
 * - A note to an administrator when something happens to their own account (free, sent by the shop's mail).
 *
 * Both go into an outbox (guard25_notification) and a cron job hands them on within a minute, so neither a slow
 * mail server nor guard25 cloud slows down the request that caused the event, and an alert survives an outage.
 */
class Alerts
{
    public const STATE_KEY = 'alerts';
    /** Never emailed one by one: too frequent, or the user hears of it already. */
    private const QUIET = ['login_success', 'login_failed', 'twofa_failed', 'ip_unblocked', 'alert_failed', 'cloud_service_failed'];
    /** Events that also go to the administrator whose account it is. */
    private const USER_EVENTS = ['new_ip_login', 'password_changed', 'twofa_recovery_used', 'twofa_reset'];
    private const RANKS = ['info' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4];
    private const OUTBOX = 'guard25_notification';
    private const MAX_ATTEMPTS = 5;
    private const PER_RUN = 20;
    private const USER_COOLDOWN = 900;
    /** Outbox rows guard25 cloud sends have the kind "cloud:<severity>:<event>" and no recipients. */
    private const CLOUD = 'cloud:';
    /** Alerts per request to guard25 cloud (its limit). */
    private const CLOUD_BATCH = 50;

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly Cloud $cloud,
        private readonly Settings $settings,
        private readonly CheckInFields $checkInFields,
        private readonly InstallationId $installation,
        private readonly StateStore $store,
        private readonly TransportBuilder $transportBuilder,
        private readonly InlineTranslation $inlineTranslation,
        private readonly TimezoneInterface $timezone,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly Findings $findings,
        private readonly Scanner $scanner,
        private readonly EventLog $eventLog,
        private readonly LoggerInterface $logger,
        private readonly Services $services
    ) {
    }

    public function enabled(): bool
    {
        return $this->cloud->has('email_alerts') && (int) $this->settings->get('alerts/enabled') === 1;
    }

    /**
     * @return list<string>
     */
    public function recipients(): array
    {
        return $this->checkInFields->alertRecipients();
    }

    public static function rank(string $severity): int
    {
        return self::RANKS[$severity] ?? 0;
    }

    /**
     * A new activity log event: queues the alert it calls for, if any.
     *
     * @param array<string, mixed> $event Row of guard25_event with data (the context).
     */
    public function onEvent(array $event): void
    {
        $type = (string) ($event['event_type'] ?? '');
        $severity = (string) ($event['severity'] ?? 'low');
        $data = is_array($event['data'] ?? null) ? $event['data'] : [];
        if ((int) $this->settings->get('alerts/users') === 1 && in_array($type, self::USER_EVENTS, true)) {
            $this->queueUserNote($type, (string) ($data['target'] ?? ''), (string) ($event['ip'] ?? ''));
        }
        if (!$this->enabled() || in_array($type, self::QUIET, true)
            || self::rank($severity) < self::rank((string) $this->settings->get('alerts/min_severity'))) {
            return;
        }

        $cooldown = $this->cooldownMinutes() * 60;
        $label = (string) (EventLog::eventTypes()[$type] ?? $type);
        $lines = [
            strtoupper($severity) . ' – ' . $label,
            '',
            (string) ($event['message'] ?? ''),
            '',
            __('Shop:') . ' ' . $this->installation->baseUrl(),
            __('Time:') . ' ' . $this->time((string) ($event['created_at'] ?? '')),
        ];
        if (($event['username'] ?? '') !== '') {
            $lines[] = __('User:') . ' ' . $event['username'];
        }
        if (($event['ip'] ?? '') !== '') {
            $lines[] = __('IP address:') . ' ' . $event['ip'];
        }
        if ($type === 'scan_finished') {
            $new = $this->scanner->last()['new'] ?? [];
            if (is_array($new) && $new !== []) {
                $lines[] = '';
                $lines[] = (string) __('New problems:');
                foreach (array_slice($new, 0, 20) as $finding) {
                    $lines[] = '- [' . strtoupper((string) ($finding['severity'] ?? '')) . '] ' . ($finding['title'] ?? '')
                        . (($finding['item'] ?? '') !== '' ? ' – ' . $finding['item'] : '');
                }
            }
            $lines[] = '';
            $lines[] = __('Details and what to do:') . ' ' . $this->adminUrl('guard25/scan/index');
        } elseif (isset($data['old_value']) || isset($data['new_value'])) {
            $lines[] = '';
            $lines[] = sprintf('%s: %s → %s', $data['setting'] ?? '', $data['old_value'] ?? '', $data['new_value'] ?? '');
        }
        $lines[] = '';
        $lines[] = (string) __('If you or your team did not cause this, act now: check the activity log, change administrator passwords and contact your developer.');
        $lines[] = __('Activity log:') . ' ' . $this->adminUrl('guard25/activity/index');
        $lines[] = '';
        $lines[] = (string) __('guard25 sends at most one email per kind of event every %1 minutes. Change this under guard25 → Settings.', (int) ($cooldown / 60));

        $this->queueCloud($type, $severity, (string) __('[guard25] %1: %2 on %3', strtoupper($severity), $label, $this->host()), $lines);
    }

    /**
     * Weekly summary (cron, Monday morning).
     */
    public function digest(bool $force = false): bool
    {
        if (!$this->cloud->has('email_alerts') || (!$force && (!$this->enabled() || (int) $this->settings->get('alerts/digest') !== 1))) {
            return false;
        }
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchPairs(
            $connection->select()
                ->from($this->resource->getTableName('guard25_event'), ['event_type', 'n' => 'COUNT(*)'])
                ->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - 7 * 86400))
                ->group('event_type')
                ->order('n DESC')
        );
        $types = EventLog::eventTypes();
        $lines = [(string) __('Security summary for %1, last 7 days.', $this->installation->baseUrl()), ''];
        if ($this->scanner->available()) {
            $counts = $this->findings->counts();
            $last = $this->scanner->last();
            $lines[] = (string) __('Open problems: %1 (critical %2, high %3).', $counts['total'], $counts['critical'], $counts['high']);
            $lines[] = $last !== null
                ? (string) __('Last scan: %1.', $this->time(gmdate('Y-m-d H:i:s', (int) $last['finished'])))
                : (string) __('No scan has run yet.');
            $lines[] = '';
        }
        $lines[] = (string) __('Events:');
        foreach ($rows as $type => $count) {
            $lines[] = sprintf('- %s: %d', (string) ($types[$type] ?? $type), (int) $count);
        }
        if ($rows === []) {
            $lines[] = '- ' . __('none');
        }
        $state = $this->store->get(self::STATE_KEY);
        $state['digest'] = time();
        $this->store->set(self::STATE_KEY, $state);
        $lines[] = '';
        $lines[] = __('Dashboard:') . ' ' . $this->adminUrl('guard25/dashboard/index');

        $this->queueCloud('weekly_summary', 'low', (string) __('[guard25] Weekly security summary for %1', $this->host()), $lines);

        return true;
    }

    /**
     * Queues a test email to the alert recipients, sent by guard25 cloud. Returns the recipients this shop reports
     * to guard25 cloud (empty: guard25 cloud uses the license owner's address), or null when the plan has no email
     * alerts.
     *
     * @return list<string>|null
     */
    public function test(): ?array
    {
        if (!$this->cloud->has('email_alerts')) {
            return null;
        }
        $this->queueCloud('test', 'low', (string) __('[guard25] Test email from %1', $this->host()), [
            (string) __('This is a test of the guard25 email alerts of %1.', $this->installation->baseUrl()),
            '',
            (string) __('If you can read this, alerts reach you. Nothing else to do.'),
        ]);

        return $this->recipients();
    }

    /**
     * Sends what waits in the outbox (cron, every minute). Returns [sent, failed].
     *
     * @return array{0: int, 1: int}
     */
    public function send(): array
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::OUTBOX);
        $waiting = static fn (bool $cloud, int $limit) => $connection->select()->from($table)
            ->where('sent_at IS NULL')
            ->where('attempts < ?', self::MAX_ATTEMPTS)
            ->where($cloud ? 'kind LIKE ?' : 'kind NOT LIKE ?', self::CLOUD . '%')
            ->order('notification_id ASC')
            ->limit($limit);
        [$sent, $failed] = $this->deliver($connection->fetchAll($waiting(true, self::CLOUD_BATCH)));
        $rows = $connection->fetchAll($waiting(false, self::PER_RUN));
        foreach ($rows as $row) {
            $id = (int) $row['notification_id'];
            $recipients = array_values(array_filter(array_map('trim', explode("\n", (string) $row['recipients']))));
            try {
                $this->mail($recipients, (string) $row['subject'], (string) $row['body']);
                $connection->update($table, ['sent_at' => gmdate('Y-m-d H:i:s'), 'attempts' => (int) $row['attempts'] + 1, 'error' => null], ['notification_id = ?' => $id]);
                $sent++;
            } catch (\Throwable $exception) {
                $attempts = (int) $row['attempts'] + 1;
                $error = mb_substr($exception->getMessage(), 0, 255);
                $connection->update($table, ['attempts' => $attempts, 'error' => $error], ['notification_id = ?' => $id]);
                $failed++;
                $this->logger->warning('guard25: alert email failed', ['exception' => $error]);
                if ($attempts >= self::MAX_ATTEMPTS) {
                    $this->eventLog->log(
                        'alert_failed',
                        EventLog::MEDIUM,
                        (string) __('An email alert could not be sent after %1 attempts: %2', $attempts, $error),
                        ['item' => mb_substr((string) $row['subject'], 0, 200)],
                        'guard25'
                    );
                }
            }
        }

        return [$sent, $failed];
    }

    /**
     * Hands security alerts to guard25 cloud, which sends them to the alert recipients and holds back repeats
     * within the cooldown. Returns [handed over, failed].
     *
     * @param list<array<string, mixed>> $rows Outbox rows of kind "cloud:...".
     * @return array{0: int, 1: int}
     */
    private function deliver(array $rows): array
    {
        if ($rows === []) {
            return [0, 0];
        }
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::OUTBOX);
        $ids = array_map(static fn (array $row): int => (int) $row['notification_id'], $rows);
        $giveUp = function (string $error) use ($connection, $table, $ids, $rows): array {
            $connection->update($table, ['attempts' => self::MAX_ATTEMPTS, 'error' => mb_substr($error, 0, 255)], ['notification_id IN (?)' => $ids]);

            return [0, count($rows)];
        };
        if (!$this->cloud->has('email_alerts')) {
            // A license that cannot be verified right now (its access token is being renewed) keeps the alerts
            // waiting for two days; without a license or with a plan that lacks email alerts they are dropped.
            $oldest = min(array_map(static fn (array $row): int => strtotime((string) $row['created_at'] . ' UTC') ?: 0, $rows));
            if ($this->cloud->isConnected() && !$this->cloud->isLicensed() && $oldest > time() - 2 * 86400) {
                return [0, 0];
            }

            return $giveUp((string) __('Email alerts are not in your plan.'));
        }
        $alerts = [];
        foreach ($rows as $row) {
            [, $severity, $event] = array_pad(explode(':', (string) $row['kind'], 3), 3, '');
            $created = strtotime((string) $row['created_at'] . ' UTC') ?: time();
            $alerts[] = [
                'id' => (int) $row['notification_id'],
                'event' => $event !== '' ? $event : 'alert',
                'severity' => in_array($severity, ['low', 'medium', 'high', 'critical'], true) ? $severity : 'high',
                'subject' => mb_substr(self::oneLine((string) $row['subject']), 0, 200),
                'lines' => array_map(static fn (string $line): string => mb_substr($line, 0, 1000), array_slice(explode("\n", (string) $row['body']), 0, 80)),
                'occurredAt' => gmdate('Y-m-d\TH:i:s\Z', $created),
            ];
        }
        $response = $this->services->call('email_alerts', '/v1/alerts', ['cooldownMinutes' => $this->cooldownMinutes(), 'alerts' => $alerts], 20);
        if ($response['status'] === 200) {
            $this->services->succeeded('email_alerts');
            $connection->update($table, ['sent_at' => gmdate('Y-m-d H:i:s'), 'attempts' => new \Zend_Db_Expr('attempts + 1'), 'error' => null], ['notification_id IN (?)' => $ids]);

            return [count($rows), 0];
        }
        if ($response['status'] === -1) {
            // guard25 cloud is pausing after errors: try again later.
            return [0, 0];
        }
        $this->services->failed('email_alerts', $response);
        $error = (string) __('guard25 cloud answered with an error: %1', (string) Cloud::errorMessage(Cloud::errorCode($response)));
        if ($response['status'] === 400) {
            return $giveUp($error);
        }
        $connection->update($table, ['attempts' => new \Zend_Db_Expr('attempts + 1'), 'error' => mb_substr($error, 0, 255)], ['notification_id IN (?)' => $ids]);
        $this->logger->warning('guard25: alerts not handed to guard25 cloud', ['error' => $error]);
        if (max(array_map(static fn (array $row): int => (int) $row['attempts'], $rows)) + 1 >= self::MAX_ATTEMPTS) {
            $this->eventLog->log(
                'alert_failed',
                EventLog::MEDIUM,
                (string) __('Email alerts could not be handed to guard25 cloud after %1 attempts: %2', self::MAX_ATTEMPTS, $error),
                ['item' => mb_substr((string) $rows[0]['subject'], 0, 200)],
                'guard25'
            );
        }

        return [0, count($rows)];
    }

    /**
     * Outbox figures for the CLI and the settings page.
     *
     * @return array{waiting: int, failed: int, sent_week: int, last_sent: string|null}
     */
    public function outbox(): array
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::OUTBOX);
        $count = fn (string $where, mixed $bind = null): int => (int) $connection->fetchOne(
            $connection->select()->from($table, ['n' => 'COUNT(*)'])->where($where, $bind)
        );

        return [
            'waiting' => $count('sent_at IS NULL AND attempts < ?', self::MAX_ATTEMPTS),
            'failed' => $count('sent_at IS NULL AND attempts >= ?', self::MAX_ATTEMPTS),
            'sent_week' => $count('sent_at >= ?', gmdate('Y-m-d H:i:s', time() - 7 * 86400)),
            'last_sent' => ($last = $connection->fetchOne($connection->select()->from($table, ['m' => 'MAX(sent_at)']))) ? (string) $last : null,
        ];
    }

    /**
     * Sent and given-up mails older than 30 days.
     */
    public function purge(): int
    {
        return $this->resource->getConnection()->delete(
            $this->resource->getTableName(self::OUTBOX),
            ['created_at < ?' => gmdate('Y-m-d H:i:s', time() - 30 * 86400)]
        );
    }

    /**
     * A note to the administrator whose account it is (new login IP, password changed, recovery code used,
     * two-factor login removed).
     */
    private function queueUserNote(string $type, string $username, string $ip): void
    {
        if ($username === '') {
            return;
        }
        $connection = $this->resource->getConnection();
        $user = $connection->fetchRow(
            $connection->select()->from($this->resource->getTableName('admin_user'), ['user_id', 'email', 'firstname'])
                ->where('username = ?', $username)
        );
        $email = is_array($user) ? strtolower(trim((string) $user['email'])) : '';
        if ($email === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            return;
        }
        $state = $this->store->get(self::STATE_KEY);
        $bucket = $type . '|' . (int) $user['user_id'];
        if (time() - (int) ($state['users'][$bucket] ?? 0) < self::USER_COOLDOWN) {
            return;
        }
        $state['users'][$bucket] = time();
        $state['users'] = array_filter((array) $state['users'], static fn ($at): bool => (int) $at > time() - self::USER_COOLDOWN);
        $this->store->set(self::STATE_KEY, $state);

        $shop = $this->host();
        $when = $this->time(gmdate('Y-m-d H:i:s'));
        [$subject, $text] = match ($type) {
            'new_ip_login' => [
                __('[%1] New login to your admin account', $shop),
                __('Someone logged in to your admin account on %1 from an IP address you have not used before: %2, %3.', $shop, $ip, $when),
            ],
            'password_changed' => [
                __('[%1] Your admin password was changed', $shop),
                __('The password of your admin account on %1 was changed on %2.', $shop, $when),
            ],
            'twofa_reset' => [
                __('[%1] Two-factor login was removed from your account', $shop),
                __('The two-factor login of your admin account on %1 was removed on %2. You set it up again at your next login.', $shop, $when),
            ],
            default => [
                __('[%1] A recovery code was used', $shop),
                __('Someone logged in to your admin account on %1 with one of your two-factor recovery codes on %2. Each code works once.', $shop, $when),
            ],
        };
        $this->queue([$email], (string) $subject, implode("\n", [
            (string) __('Hello %1,', trim((string) $user['firstname']) !== '' ? trim((string) $user['firstname']) : $username),
            '',
            (string) $text,
            '',
            (string) __('If this was you, you can ignore this email.'),
            (string) __('If it was NOT you, your account is in danger: change your password now and tell the shop owner.'),
        ]), 'user_' . $type);
    }

    /**
     * Queues a security alert that guard25 cloud sends to the alert recipients.
     *
     * @param list<string> $lines
     */
    private function queueCloud(string $event, string $severity, string $subject, array $lines): void
    {
        $severity = self::rank($severity) < 1 ? 'low' : $severity;
        $event = substr((string) preg_replace('/[^a-z0-9_.]/', '_', strtolower($event)), 0, 80);
        $this->queue([], $subject, implode("\n", $lines), self::CLOUD . $severity . ':' . ($event !== '' ? $event : 'alert'));
    }

    private function cooldownMinutes(): int
    {
        return max(1, min(1440, (int) $this->settings->get('alerts/cooldown')));
    }

    /**
     * @param list<string> $recipients
     */
    private function queue(array $recipients, string $subject, string $body, string $kind): void
    {
        $this->resource->getConnection()->insert($this->resource->getTableName(self::OUTBOX), [
            'recipients' => implode("\n", $recipients),
            'subject' => mb_substr(self::oneLine($subject), 0, 255),
            'body' => self::plain($body),
            'kind' => mb_substr($kind, 0, 100),
            'created_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /**
     * @param list<string> $recipients
     */
    private function mail(array $recipients, string $subject, string $body): void
    {
        $recipients = array_values(array_filter($recipients, static fn (string $email): bool => filter_var($email, FILTER_VALIDATE_EMAIL) !== false));
        if ($recipients === []) {
            throw new \RuntimeException('no valid recipient');
        }
        $this->inlineTranslation->suspend();
        try {
            $builder = $this->transportBuilder
                ->setTemplateIdentifier('guard25_alert')
                ->setTemplateOptions(['area' => \Magento\Framework\App\Area::AREA_ADMINHTML, 'store' => 0])
                ->setTemplateVars(['subject' => self::oneLine($subject), 'body' => self::plain($body)])
                ->setFromByScope('general', 0);
            foreach ($recipients as $email) {
                $builder->addTo($email);
            }
            $builder->getTransport()->sendMessage();
        } finally {
            $this->inlineTranslation->resume();
        }
    }

    /**
     * Text without control characters (keeps line breaks and tabs).
     */
    public static function plain(string $text): string
    {
        return (string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', mb_scrub($text, 'UTF-8'));
    }

    public static function oneLine(string $text): string
    {
        return trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_scrub($text, 'UTF-8')));
    }

    private function host(): string
    {
        return (string) (parse_url($this->installation->baseUrl(), PHP_URL_HOST) ?: 'Magento');
    }

    private function time(string $utc): string
    {
        try {
            return $this->timezone->formatDateTime(new \DateTime(($utc !== '' ? $utc : 'now') . ' UTC'), \IntlDateFormatter::MEDIUM, \IntlDateFormatter::SHORT);
        } catch (\Throwable) {
            return $utc . ' UTC';
        }
    }

    /**
     * Admin address of a guard25 page. Built from the base URL and the admin path, because cron has no admin
     * session; the administrator logs in first and then lands on the page.
     */
    private function adminUrl(string $route): string
    {
        try {
            $frontName = (string) $this->deploymentConfig->get('backend/frontName');
        } catch (\Throwable) {
            $frontName = '';
        }

        return rtrim($this->installation->baseUrl(), '/') . '/' . ($frontName !== '' ? $frontName : 'admin') . '/' . $route . '/';
    }
}
