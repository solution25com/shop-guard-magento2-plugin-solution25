<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\ResourceConnection;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Settings;

/**
 * Off-site activity log: copies new events of the activity log to guard25 cloud (POST /v1/activity),
 * oldest first, at most 200 a request. The service keeps them where an attacker on this shop cannot delete them,
 * and emails the critical ones (off-site alerts).
 *
 * - A cron job every minute uploads what is new.
 * - The cursor is the id of the last event the service took (its lastId).
 * - Settings → Activity log → "Off-site copy" (on by default). Switching it off sends that change as the last
 *   event, then nothing more. Switching it on again starts with that change: events logged while off are not sent.
 */
class OffsiteLog
{
    public const STATE_KEY = 'offsite_log';
    public const SETTING = 'log/offsite';
    /** Name of the off-site switch the service recognises (it alerts when it goes off). */
    public const SWITCH_NAME = 'guard25.offsite_log';
    private const BATCH = 200;
    private const BATCHES_PER_RUN = 5;
    private const MAX_KEYS = 32;
    private const MAX_STRING = 2000;
    /** Stored context that is never sent. */
    private const PRIVATE_KEYS = ['user_agent'];
    private const TABLE = 'guard25_event';

    /** guard25 setting keys as the service names them. */
    private const SETTING_NAMES = [
        'log/offsite' => 'offsite_log',
        'login/enabled' => 'ip_blocking_enabled',
        'passwords/leaked' => 'leaked_enabled',
        'passwords/customers' => 'leaked_customers',
        'scan/auto' => 'scan_auto',
    ];

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly Cloud $cloud,
        private readonly Services $services,
        private readonly Settings $settings,
        private readonly StateStore $store
    ) {
    }

    /**
     * Whether the plan keeps the activity history on guard25 cloud: the activity log feature of every paid plan, or
     * the off-site activity log, as in guard25 for WordPress. The log in the shop is free and needs neither.
     */
    public function allowed(): bool
    {
        return $this->cloud->has('offsite_log') || $this->cloud->has('activity_log');
    }

    /**
     * Feature the copy is sent under, and the key its failures are kept under.
     */
    public function feature(): string
    {
        return $this->cloud->has('offsite_log') ? 'offsite_log' : 'activity_log';
    }

    public function isEnabled(): bool
    {
        return $this->allowed() && (int) $this->settings->get(self::SETTING) === 1;
    }

    /**
     * A new event: remembers where the copy starts, or where it stops when the switch goes off.
     *
     * @param array<string, mixed> $event Event row with id, event_type and data (context).
     */
    public function onEvent(array $event): void
    {
        $id = (int) ($event['id'] ?? 0);
        if ($id <= 0 || !$this->allowed()) {
            return;
        }
        $state = $this->state();
        $changed = false;
        if ($state['cursor'] === null) {
            // First event since the feature started: the copy starts here.
            $state['cursor'] = $id - 1;
            $changed = true;
        }
        $switch = self::offsiteSwitch($event);
        if ($switch !== null) {
            if ($switch === false) {
                // Switched off: this event is the last one sent.
                $state['final'] = $id;
                $state['resume'] = 0;
            } elseif ($state['final'] > $state['cursor']) {
                // On again before the "off" event was sent: send it, then go on from here.
                $state['resume'] = $id;
            } else {
                // On again: start with this event, skip what was logged while off.
                $state['cursor'] = max((int) $state['cursor'], $id - 1);
                $state['final'] = 0;
            }
            $changed = true;
        }
        if ($changed) {
            $this->save($state);
        }
    }

    /**
     * Uploads new events (cron). Returns the number of events the service took.
     */
    public function upload(): int
    {
        if (!$this->cloud->isLicensed() || !$this->allowed()) {
            return 0;
        }
        $state = $this->state();
        if ($state['cursor'] === null) {
            // The feature just started: copy what is logged from now on.
            $state['cursor'] = $this->lastId();
            $this->save($state);

            return 0;
        }
        $sentTotal = 0;
        for ($run = 0; $run < self::BATCHES_PER_RUN; $run++) {
            $state = $this->state();
            $enabled = (int) $this->settings->get(self::SETTING) === 1;
            $cursor = (int) $state['cursor'];
            $final = $state['final'];

            if ($final > 0 && $cursor >= $final) {
                // The "switched off" event was sent.
                if ($state['resume'] > 0) {
                    $state['cursor'] = max($cursor, $state['resume'] - 1);
                }
                $state['final'] = 0;
                $state['resume'] = 0;
                $this->save($state);
                if (!$enabled) {
                    return $sentTotal;
                }
                continue;
            }
            if (!$enabled && $final === 0) {
                return $sentTotal;
            }
            $rows = $this->rows($cursor, $final, self::BATCH);
            if ($rows === []) {
                return $sentTotal;
            }
            $events = array_map([self::class, 'map'], $rows);
            $sent = (int) end($rows)['event_id'];

            $feature = $this->feature();
            $response = $this->services->call($feature, '/v1/activity', ['events' => $events], 15);
            if ($response['status'] !== 200) {
                $this->services->failed($feature, $response);
                if ($response['status'] === 400) {
                    // The service refuses this batch for good: skip it, or the copy would stop here forever.
                    $this->moveCursor($sent);
                }

                return $sentTotal;
            }
            $this->services->succeeded($feature);
            $last = $response['body']['lastId'] ?? null;
            $last = is_int($last) ? $last : $sent;
            $this->moveCursor(min(max($last, $cursor), $sent));
            $state = $this->state();
            $state['uploaded'] = time();
            $this->save($state);
            $sentTotal += count($rows);

            if (count($rows) < self::BATCH && !($final > 0 && $sent >= $final)) {
                return $sentTotal;
            }
        }

        return $sentTotal;
    }

    /**
     * Events waiting to be copied.
     */
    public function pending(): int
    {
        $state = $this->state();
        if ($state['cursor'] === null) {
            return 0;
        }
        $connection = $this->resource->getConnection();
        $select = $connection->select()->from($this->table(), ['n' => 'COUNT(*)'])->where('event_id > ?', $state['cursor']);
        if ($state['final'] > 0) {
            $select->where('event_id <= ?', $state['final']);
        } elseif ((int) $this->settings->get(self::SETTING) !== 1) {
            return 0;
        }

        return (int) $connection->fetchOne($select);
    }

    /**
     * Whether a settings change switches the off-site copy: true on, false off, null not touched.
     *
     * @param array<string, mixed> $event
     */
    public static function offsiteSwitch(array $event): ?bool
    {
        if (($event['event_type'] ?? '') !== 'settings_changed') {
            return null;
        }
        $data = is_array($event['data'] ?? null) ? $event['data'] : [];
        $keys = array_filter(array_map('trim', explode(',', (string) ($data['keys'] ?? ''))));
        if (!in_array(self::SETTING, $keys, true)) {
            return null;
        }
        $off = array_filter(array_map('trim', explode(',', (string) ($data['off'] ?? ''))));

        return !in_array(self::SETTING, $off, true);
    }

    /**
     * One event as the service takes it, with the agreed event name and the summary fields the service shows in
     * its alerts (actor, target, role, setting, extension, client_ip, severity, count, result).
     *
     * @param array<string, mixed> $row Row of guard25_event.
     * @return array<string, mixed>
     */
    public static function map(array $row): array
    {
        $type = (string) ($row['event_type'] ?? '');
        $stored = json_decode((string) ($row['context'] ?? ''), true);
        $stored = is_array($stored) ? $stored : [];
        $severity = (string) ($row['severity'] ?? '');
        $event = null;
        $summary = [
            'actor' => (string) ($row['username'] ?? ''),
            'client_ip' => (string) ($row['ip'] ?? ''),
            'severity' => $severity,
        ];

        switch ($type) {
            case 'admin_created':
                $event = 'admin.user_created';
                break;
            case 'admin_deleted':
                $event = 'admin.user_deleted';
                break;
            case 'admin_changed':
                $setting = (string) ($stored['setting'] ?? '');
                if ($setting === 'email') {
                    $event = 'admin.user_email_changed';
                } elseif ($setting === '' && ($stored['new_value'] ?? '') === 'active') {
                    $event = 'admin.user_activated';
                }
                break;
            case 'role_changed':
                $event = 'admin.role_assigned';
                $summary['role'] = (string) ($stored['new_value'] ?? '');
                break;
            case 'role_saved':
                if (!isset($stored['old_value'])) {
                    $event = 'admin.role_created';
                }
                break;
            case 'role_permissions_changed':
                $event = 'admin.role_privileges_changed';
                break;
            case 'integration_changed':
                $result = (string) ($stored['result'] ?? '');
                $event = $result === 'created' ? 'admin.integration_created'
                    : ($result === 'activated' ? 'admin.integration_promoted' : 'admin.integration_changed');
                break;
            case 'admin_token_issued':
                $event = 'admin.access_key_created';
                break;
            case 'password_changed':
                $event = 'admin.user_password_changed';
                break;
            case 'twofa_reset':
                $event = ($stored['source'] ?? '') === 'cli' ? 'two_factor.cli_reset' : 'two_factor.admin_reset';
                break;
            case 'lock_changed':
                $action = (string) ($stored['action'] ?? 'lock');
                $event = ['unlock' => 'config_lock.temporary_unlock', 'lock' => 'config_lock.enabled'][$action] ?? 'config_lock.enabled';
                if (isset($stored['minutes'])) {
                    // For the service's alert emails, which are in English.
                    $summary['result'] = 'unlocked for ' . (int) $stored['minutes'] . ' minutes';
                }
                break;
            case 'lock_blocked':
                $event = 'config_lock.blocked';
                $summary['result'] = 'refused';
                break;
            case 'cloud_disconnected':
                $event = 'license.deactivated';
                break;
            case 'license_replaced':
                $event = 'license.replaced';
                break;
            case 'scan_finished':
                // The event's severity is that of the worst new finding.
                $new = (int) ($stored['new'] ?? 0);
                if ($new > 0 && in_array($severity, [EventLog::CRITICAL, EventLog::HIGH], true)) {
                    $event = 'scan.new_findings';
                    $summary['count'] = $new;
                }
                break;
            case 'vulnerability_found':
                $event = 'update.security_advisory';
                $summary['extension'] = (string) ($stored['package'] ?? '');
                break;
            case 'ip_blocked':
                if (($stored['source'] ?? '') === 'admin') {
                    $event = 'admin_login.ip_locked';
                }
                break;
            case 'settings_changed':
                $event = 'configuration.changed';
                $keys = array_values(array_filter(array_map('trim', explode(',', (string) ($stored['keys'] ?? '')))));
                $off = array_values(array_filter(array_map('trim', explode(',', (string) ($stored['off'] ?? '')))));
                $key = in_array(OffsiteLog::SETTING, $keys, true) ? OffsiteLog::SETTING : ($off[0] ?? ($keys[0] ?? 'settings'));
                $summary['setting'] = 'guard25.' . (self::SETTING_NAMES[$key] ?? str_replace('/', '_', $key));
                if (isset(self::SETTING_NAMES[$key])) {
                    $summary['result'] = in_array($key, $off, true) ? 'off' : 'on';
                }
                if ($off !== []) {
                    $summary['severity'] = EventLog::HIGH;
                }
                break;
            case 'config_changed':
                $event = 'configuration.changed';
                $summary['setting'] = 'magento.' . (string) ($stored['setting'] ?? 'setting');
                break;
            case 'module_added':
                $event = 'plugin.installed';
                $summary['extension'] = (string) ($stored['module'] ?? '');
                $summary['result'] = 'installed';
                break;
            case 'module_enabled':
            case 'module_disabled':
            case 'module_removed':
                $event = ['module_enabled' => 'plugin.activated', 'module_disabled' => 'plugin.deactivated', 'module_removed' => 'plugin.deleted'][$type];
                $summary['extension'] = (string) ($stored['module'] ?? '');
                break;
            case 'package_changed':
                $event = 'plugin.updated';
                $summary['extension'] = (string) ($stored['package'] ?? '');
                $summary['result'] = 'updated';
                break;
            case 'theme_switched':
                $event = 'theme.switched';
                $summary['extension'] = (string) ($stored['new_value'] ?? '');
                break;
        }

        $item = [
            'id' => (int) ($row['event_id'] ?? 0),
            'event' => $event ?? self::defaultName($type),
            'occurredAt' => self::isoTime((string) ($row['created_at'] ?? '')),
        ];
        $context = self::context($summary, $stored);
        if ($context !== []) {
            $item['context'] = $context;
        }

        return $item;
    }

    /**
     * The name for types without an agreed one: the first "_" becomes "." (login_failed → login.failed).
     */
    private static function defaultName(string $type): string
    {
        $name = (string) preg_replace('/_/', '.', strtolower($type), 1);
        $name = substr((string) preg_replace('/[^a-z0-9_.]/', '_', $name), 0, 100);

        return preg_match('/^[a-z0-9_.]{1,100}$/', $name) === 1 ? $name : 'event.unknown';
    }

    /**
     * Summary fields first, then what was stored with the event (plain values only, never the user agent).
     *
     * @param array<string, mixed> $summary
     * @param array<string, mixed> $stored
     * @return array<string, scalar|null>
     */
    private static function context(array $summary, array $stored): array
    {
        $context = [];
        foreach ($summary as $key => $value) {
            if ($value !== '' && $value !== null) {
                $context[$key] = $value;
            }
        }
        foreach ($stored as $key => $value) {
            if (count($context) >= self::MAX_KEYS) {
                break;
            }
            if (!is_string($key) || isset($context[$key]) || in_array($key, self::PRIVATE_KEYS, true)
                || preg_match('/^[a-z][a-z0-9_]{0,63}$/', $key) !== 1) {
                continue;
            }
            if (!is_scalar($value) && $value !== null || (is_float($value) && !is_finite($value))) {
                continue;
            }
            $context[$key] = $value;
        }
        foreach ($context as $key => $value) {
            if (is_string($value)) {
                $context[$key] = mb_substr(mb_scrub($value, 'UTF-8'), 0, self::MAX_STRING);
            }
        }

        return array_slice($context, 0, self::MAX_KEYS, true);
    }

    private static function isoTime(string $utc): string
    {
        $time = strtotime($utc . ' UTC');

        return gmdate('Y-m-d\TH:i:s\Z', $time === false ? time() : $time);
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function rows(int $after, int $upto, int $limit): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->table(), ['event_id', 'event_type', 'severity', 'username', 'ip', 'context', 'created_at'])
            ->where('event_id > ?', $after)
            ->order('event_id ASC')
            ->limit($limit);
        if ($upto > 0) {
            $select->where('event_id <= ?', $upto);
        }

        return array_values($connection->fetchAll($select));
    }

    private function lastId(): int
    {
        $connection = $this->resource->getConnection();

        return (int) $connection->fetchOne($connection->select()->from($this->table(), ['m' => 'MAX(event_id)']));
    }

    private function moveCursor(int $id): void
    {
        $state = $this->state();
        $state['cursor'] = max((int) $state['cursor'], $id);
        $this->save($state);
    }

    /**
     * cursor: last event the service has (null before the first event); final: the "switched off" event, sent as
     * the last one (0: none); resume: switched on again before final was sent; uploaded: time of the last upload.
     *
     * @return array{cursor: int|null, final: int, resume: int, uploaded: int}
     */
    public function state(): array
    {
        $state = $this->store->get(self::STATE_KEY);

        return [
            'cursor' => isset($state['cursor']) ? max(0, (int) $state['cursor']) : null,
            'final' => max(0, (int) ($state['final'] ?? 0)),
            'resume' => max(0, (int) ($state['resume'] ?? 0)),
            'uploaded' => (int) ($state['uploaded'] ?? 0),
        ];
    }

    /**
     * @param array<string, mixed> $state
     */
    private function save(array $state): void
    {
        $this->store->set(self::STATE_KEY, $state);
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
