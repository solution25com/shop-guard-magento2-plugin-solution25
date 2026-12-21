<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\ProductMetadataInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\Framework\Phrase;
use Solution25\Guard25\EventLog\EventLog;

/**
 * License of this shop at the guard25 license service (guard25-backend, API v1).
 *
 * Two-factor login, IP blocking, the firewall, the configuration lock and the activity log are free and never contact
 * the service. Every other feature
 * runs only while a valid, unexpired access token (Ed25519, bound to this installation) lists it,
 * so editing the database cannot unlock a plan. Nothing is sent before an administrator installs
 * a license key.
 */
class Cloud
{
    public const VERSION = '0.1.0';
    public const PLATFORM = 'magento';
    public const PRODUCT = 'guard25-magento';

    public const STATE_NOT_CONFIGURED = 'not_configured';
    public const STATE_NOT_ACTIVATED = 'not_activated';
    public const STATE_ACTIVE = 'active';
    public const STATE_GRACE = 'grace';
    public const STATE_UNREACHABLE = 'unreachable';
    public const STATE_INACTIVE = 'inactive';
    public const STATE_REPLACED = 'replaced';
    public const STATE_INVALID = 'invalid';
    public const STATE_DISCONNECTED = 'disconnected';
    public const STATE_SHOP_LIMIT = 'shop_limit_reached';
    public const STATE_MOVED = 'moved';

    public const USABLE = [self::STATE_ACTIVE, self::STATE_GRACE];
    public const RETRY_BY_ACTIVATION = [self::STATE_ACTIVE, self::STATE_GRACE, self::STATE_INACTIVE, self::STATE_SHOP_LIMIT];

    public const FEATURES = [
        'ip_blocking', 'leaked_passwords', 'activity_log', 'malware_scan', 'two_factor', 'security_scan', 'firewall',
        'email_alerts', 'vulnerability_alerts', 'security_reports', 'config_lock', 'cloud_check', 'offsite_log',
        'offsite_alerts', 'ip_reputation', 'uptime_monitoring',
    ];
    /**
     * Features that run only in the shop and need no license, as in guard25 for WordPress. Everything else uses
     * guard25 cloud, so the module ships no code that a license check alone would protect.
     */
    public const FREE = ['ip_blocking', 'two_factor', 'firewall', 'config_lock'];
    public const CHECK_IN_SECONDS = 3600;

    private const STATE_KEY = 'license';
    private const REFRESH_BEFORE = 86400;
    private const KEY_PATTERN = '/^S25MG[0-9A-Z]{24}$/';
    private const LOCK = 'guard25_license';

    /** @var array<string, mixed>|null */
    private ?array $entitlement = null;

    public function __construct(
        private readonly ApiSettings $settings,
        private readonly Client $client,
        private readonly StateStore $store,
        private readonly InstallationId $installation,
        private readonly EncryptorInterface $encryptor,
        private readonly LockManagerInterface $lockManager,
        private readonly EventLog $eventLog,
        private readonly CheckInFields $checkInFields,
        private readonly Telemetry $telemetry,
        private readonly ProductMetadataInterface $productMetadata
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function state(): array
    {
        $state = $this->store->get(self::STATE_KEY);

        return !empty($state['license_key']) ? $state : [];
    }

    public function isConnected(): bool
    {
        return $this->state() !== [];
    }

    /**
     * @return array{active: bool, plan: string, state: string, features: list<string>, until: int, reason: string}
     */
    public function entitlement(): array
    {
        if ($this->entitlement !== null) {
            return $this->entitlement;
        }
        $none = ['active' => false, 'plan' => 'none', 'state' => 'none', 'features' => [], 'until' => 0, 'reason' => 'not_connected'];
        $state = $this->state();
        if ($state === []) {
            return $this->entitlement = $none;
        }
        $payload = $this->verifiedPayload($state);
        if ($payload === null) {
            return $this->entitlement = ['reason' => (string) ($state['status'] ?? '')] + $none;
        }

        return $this->entitlement = [
            'active' => true,
            'plan' => $payload['pln'],
            'state' => $payload['st'],
            'features' => array_values(array_intersect(self::FEATURES, $payload['feat'])),
            'until' => $payload['exp'],
            'reason' => '',
        ];
    }

    public function isLicensed(): bool
    {
        return $this->entitlement()['active'];
    }

    public function has(string $feature): bool
    {
        return in_array($feature, self::FREE, true) || $this->entitled($feature);
    }

    /**
     * Whether the license's plan includes a feature. Unlike has(), free features count only when the plan lists them:
     * use it for the guard25 cloud services behind a free feature, such as the firewall rule updates.
     */
    public function entitled(string $feature): bool
    {
        return in_array($feature, $this->entitlement()['features'], true);
    }

    /**
     * @return array<string, mixed>
     */
    public function license(): array
    {
        $state = $this->state();
        if (!$this->settings->isConfigured()) {
            $status = self::STATE_NOT_CONFIGURED;
        } elseif ($state === []) {
            $status = self::STATE_NOT_ACTIVATED;
        } else {
            $status = (string) $state['status'];
            if (in_array($status, self::USABLE, true) && $this->moved($state)) {
                $status = self::STATE_MOVED;
            } elseif (in_array($status, self::USABLE, true) && $this->verifiedPayload($state) === null) {
                $status = self::STATE_UNREACHABLE;
            }
        }
        $entitlement = $this->entitlement();
        $plan = (string) ($state['plan_id'] ?? '');

        return [
            'state' => $status,
            'active' => $entitlement['active'],
            'plan' => $plan !== '' ? $plan : $entitlement['plan'],
            'plan_name' => (string) ($state['plan_name'] ?? ''),
            'shop_limit' => (int) ($state['shop_limit'] ?? 0),
            'shops_used' => (int) ($state['shops_used'] ?? 0),
            'features' => $entitlement['features'],
            'key_hint' => (string) ($state['key_hint'] ?? ''),
            'licensed_to' => (string) ($state['licensed_to'] ?? ''),
            'instance_id' => (string) ($this->installation->instanceId() ?? ($state['instance_id'] ?? '')),
            'paid_until' => (int) ($state['paid_until'] ?? 0),
            'grace_until' => (int) ($state['grace_until'] ?? 0),
            'until' => (int) ($state['token_expires_at'] ?? 0),
            'checked_at' => (int) ($state['last_checked_at'] ?? 0),
            'error' => (string) ($state['last_error'] ?? ''),
            'telemetry_consent' => !empty($state['telemetry_consent']),
        ];
    }

    public static function normalizeKey(#[\SensitiveParameter] string $key): ?string
    {
        $compact = strtoupper((string) preg_replace('/[\s-]+/', '', $key));
        if (!str_starts_with($compact, 'S25MG')) {
            return null;
        }
        $compact = 'S25MG' . strtr(substr($compact, 5), ['I' => '1', 'L' => '1', 'O' => '0']);
        if (preg_match(self::KEY_PATTERN, $compact) !== 1) {
            return null;
        }

        return 'S25-MG-' . implode('-', str_split(substr($compact, 5), 6));
    }

    /**
     * @return array{ok: bool, error?: string}
     */
    public function connect(#[\SensitiveParameter] string $licenseKey, bool $consent, ?string $actor = null): array
    {
        $key = self::normalizeKey($licenseKey);
        if ($key === null) {
            return ['ok' => false, 'error' => 'invalid_license_key'];
        }
        if (!$this->settings->isConfigured()) {
            return ['ok' => false, 'error' => self::STATE_NOT_CONFIGURED];
        }
        $instanceId = $this->installation->instanceId();
        if ($instanceId === null) {
            return ['ok' => false, 'error' => 'shop_id_unavailable'];
        }

        $response = $this->client->post('/v1/licenses/activate', $this->activationBody($key, $instanceId));
        if ($response['status'] !== 200) {
            return ['ok' => false, 'error' => self::errorCode($response)];
        }
        $token = (string) ($response['body']['token'] ?? '');
        $payload = $this->verify($token, $instanceId);
        if ($payload === null) {
            return ['ok' => false, 'error' => 'invalid_token'];
        }

        $previous = $this->state();
        $previousKey = $previous !== [] ? $this->open((string) $previous['license_key']) : null;
        $replaced = $previousKey !== null && !hash_equals($previousKey, $key);
        if ($replaced) {
            $this->client->post('/v1/licenses/deactivate', [
                'licenseKey' => $previousKey,
                'instanceId' => (string) $previous['instance_id'],
                'product' => self::PRODUCT,
            ]);
        }
        $fields = $this->licenseFields($response['body'], $token, $payload, self::hint($key));
        $this->save([
            'license_key' => $this->encryptor->encrypt($key),
            'instance_id' => $instanceId,
            'telemetry_consent' => $consent,
            'activated_at' => time(),
        ] + $fields);
        // Plan ids are generated (plan_xxxx): the log names the plan as guard25 cloud does.
        $planName = $fields['plan_name'] !== '' ? $fields['plan_name'] : $this->planLabel($payload['pln']);

        if ($replaced) {
            $this->eventLog->log(
                'license_replaced',
                EventLog::HIGH,
                (string) __('License %1 replaced with %2 (%3).', self::hint($previousKey), self::hint($key), $planName),
                ['target' => self::hint($key), 'old_value' => self::hint($previousKey), 'plan' => $payload['pln']],
                $actor
            );
        } else {
            $this->eventLog->log(
                'cloud_connected',
                EventLog::MEDIUM,
                (string) __('guard25 %1 license installed (%2).', $planName, self::hint($key)),
                ['target' => self::hint($key), 'plan' => $payload['pln']],
                $actor
            );
        }

        return ['ok' => true];
    }

    public function checkIn(bool $reconnect = false): string
    {
        if (!$this->lockManager->lock(self::LOCK, 0)) {
            $state = $this->state();

            return $state !== [] ? (string) $state['status'] : self::STATE_NOT_ACTIVATED;
        }
        try {
            return $this->checkInLocked($reconnect);
        } finally {
            $this->lockManager->unlock(self::LOCK);
            $this->entitlement = null;
        }
    }

    public function checkInDue(int $seconds = self::CHECK_IN_SECONDS): bool
    {
        $state = $this->state();
        if ($state === [] || !$this->settings->isConfigured()) {
            return false;
        }
        if (!in_array((string) $state['status'], self::RETRY_BY_ACTIVATION, true) && !$this->moved($state)) {
            return false;
        }

        return time() - (int) ($state['last_checked_at'] ?? 0) >= $seconds;
    }

    /**
     * @return array{ok: bool, error?: string}
     */
    public function disconnect(?string $actor = null): array
    {
        $state = $this->state();
        if ($state === []) {
            return ['ok' => true];
        }
        $key = $this->open((string) $state['license_key']);
        if ($key !== null && $this->settings->isConfigured()) {
            $response = $this->client->post('/v1/licenses/deactivate', [
                'licenseKey' => $key,
                'instanceId' => (string) $state['instance_id'],
                'product' => self::PRODUCT,
            ]);
            if (!in_array($response['status'], [204, 404], true)
                && !in_array((string) $state['status'], [self::STATE_DISCONNECTED, self::STATE_REPLACED, self::STATE_INVALID], true)) {
                return ['ok' => false, 'error' => self::errorCode($response)];
            }
        }
        $this->store->delete(self::STATE_KEY);
        $this->store->delete(Services::STATE_KEY);
        $this->entitlement = null;
        $this->eventLog->log(
            'cloud_disconnected',
            in_array((string) $state['status'], self::USABLE, true) ? EventLog::HIGH : EventLog::MEDIUM,
            (string) __('License %1 disconnected from this shop.', (string) $state['key_hint']),
            ['target' => (string) $state['key_hint']],
            $actor
        );

        return ['ok' => true];
    }

    public function setTelemetryConsent(bool $consent): bool
    {
        $state = $this->state();
        if ($state === []) {
            return false;
        }

        return $this->update(['telemetry_consent' => $consent], (string) $state['license_key']);
    }

    public function accessToken(bool $force = false): ?string
    {
        if (!$this->settings->isConfigured()) {
            return null;
        }
        $state = $this->state();
        if ($state === []) {
            return null;
        }
        $payload = $force ? null : $this->verifiedPayload($state);
        if ($payload !== null && $payload['exp'] - time() > self::REFRESH_BEFORE) {
            return (string) $state['token'];
        }
        $this->checkIn();
        $state = $this->state();

        return $state !== [] && $this->verifiedPayload($state) !== null ? (string) $state['token'] : null;
    }

    public function registrationLink(string $returnUrl): string
    {
        $url = rtrim($this->settings->portalUrl(), '/') . '/account/create';

        return $url . '?' . http_build_query(['plugin' => 'guard25', 'platform' => self::PLATFORM, 'return' => $returnUrl]);
    }

    public function portalUrl(): string
    {
        return $this->settings->portalUrl();
    }

    /**
     * @return array<string, Phrase>
     */
    public static function featureNames(): array
    {
        return [
            'ip_blocking' => __('IP blocking'),
            'leaked_passwords' => __('Leaked password protection'),
            'activity_log' => __('Activity history on guard25 cloud'),
            'malware_scan' => __('File and malware scan'),
            'two_factor' => __('Two-factor login'),
            'security_scan' => __('Security scan'),
            'firewall' => __('Firewall'),
            'email_alerts' => __('Email notifications'),
            'vulnerability_alerts' => __('Vulnerability alerts'),
            'security_reports' => __('Security reports'),
            'config_lock' => __('Configuration lock'),
            'cloud_check' => __('Cloud check of suspicious files'),
            'offsite_log' => __('Activity history on guard25 cloud'),
            'offsite_alerts' => __('Off-site alerts'),
            'ip_reputation' => __('IP reputation feed'),
            'uptime_monitoring' => __('Uptime monitoring'),
        ];
    }

    /**
     * @return array<string, Phrase>
     */
    public static function stateLabels(): array
    {
        return [
            self::STATE_NOT_CONFIGURED => __('Not available on this installation'),
            self::STATE_NOT_ACTIVATED => __('No license'),
            self::STATE_ACTIVE => __('Active'),
            self::STATE_GRACE => __('Old key, replace it soon'),
            self::STATE_UNREACHABLE => __('License service unreachable'),
            self::STATE_INACTIVE => __('Subscription ended or unpaid'),
            self::STATE_REPLACED => __('Key was replaced'),
            self::STATE_INVALID => __('Key revoked or unknown'),
            self::STATE_DISCONNECTED => __('Disconnected on my.solution25'),
            self::STATE_SHOP_LIMIT => __('Shop limit reached'),
            self::STATE_MOVED => __('Shop address changed'),
        ];
    }

    public static function errorMessage(string $code): Phrase
    {
        $messages = [
            'invalid_license_key' => __('This is not a valid license key. It looks like S25-MG-XXXXXX-XXXXXX-XXXXXX-XXXXXX.'),
            'license_not_found' => __('No license exists with this key.'),
            'license_inactive' => __('This license is not active. Check the subscription on my.solution25.'),
            'license_key_replaced' => __('This key was replaced by a new one. Use the new key from my.solution25.'),
            'shop_limit_reached' => __('Your plan is used on all the shops it allows. Disconnect a shop on my.solution25 or upgrade.'),
            'feature_not_in_plan' => __('This feature is not in your plan.'),
            'rate_limited' => __('Too many attempts. Try again in a few minutes.'),
            'quota_exceeded' => __('The monthly limit of cloud checks is used up. It resets at the start of next month.'),
            'unavailable' => __('The license service could not be reached. Try again later.'),
            'not_configured' => __('Licensing is not available on this installation.'),
            'shop_id_unavailable' => __('The shop address has no host name, so the shop cannot be identified.'),
            'invalid_token' => __('The license service sent an invalid answer.'),
            'invalid_request' => __('The license service refused the request.'),
        ];

        return $messages[$code] ?? $messages['unavailable'];
    }

    /**
     * @param array{status: int, body: array<string, mixed>} $response
     */
    public static function errorCode(array $response): string
    {
        $code = $response['body']['error']['code'] ?? null;
        if (is_string($code) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $code) === 1) {
            return $code;
        }
        $byStatus = [400 => 'invalid_license_key', 401 => 'invalid_token', 403 => 'license_inactive',
            404 => 'license_not_found', 409 => 'shop_limit_reached', 429 => 'rate_limited'];

        return $byStatus[$response['status']] ?? 'unavailable';
    }

    public function planLabel(string $plan): string
    {
        $labels = ['basic' => __('Basic'), 'pro' => __('Pro'), 'premium' => __('Premium'), 'enterprise' => __('Enterprise'), 'none' => __('No license'), '' => __('No license')];

        return isset($labels[$plan]) ? (string) $labels[$plan] : ucfirst($plan);
    }

    private function checkInLocked(bool $reconnect): string
    {
        $state = $this->state();
        if ($state === []) {
            return self::STATE_NOT_ACTIVATED;
        }
        $previous = (string) $state['status'];
        $sealedKey = (string) $state['license_key'];
        $instanceId = $this->installation->instanceId();
        if (!$this->settings->isConfigured() || $instanceId === null) {
            return $previous;
        }

        if ($this->verifiedPayload($state) !== null) {
            $response = $this->client->post('/v1/licenses/check-in', $this->checkInBody($state), (string) $state['token']);
        } elseif (in_array($previous, self::RETRY_BY_ACTIVATION, true) || $reconnect || $this->moved($state)) {
            $key = $this->open($sealedKey);
            if ($key === null) {
                $updated = $this->update([
                    'status' => self::STATE_INVALID, 'token' => '', 'token_expires_at' => 0,
                    'last_error' => 'license_key_unreadable', 'last_checked_at' => time(),
                ], $sealedKey);

                return $this->recordChange($state, self::STATE_INVALID, $updated);
            }
            $response = $this->client->post('/v1/licenses/activate', $this->activationBody($key, $instanceId));
        } else {
            return $previous;
        }

        if ($response['status'] === 200) {
            $token = (string) ($response['body']['token'] ?? '');
            $payload = $this->verify($token, $instanceId);
            if ($payload === null) {
                $this->update(['last_checked_at' => time(), 'last_error' => 'invalid_token'], $sealedKey);

                return $previous;
            }
            $updated = $this->update(
                ['instance_id' => $instanceId] + $this->licenseFields($response['body'], $token, $payload, (string) $state['key_hint']),
                $sealedKey
            );

            return $this->recordChange($state, $payload['st'], $updated);
        }

        $code = self::errorCode($response);
        $status = match (true) {
            $response['status'] === 401 && ($response['body']['error']['code'] ?? null) === 'invalid_token' => self::STATE_DISCONNECTED,
            $code === 'license_inactive' => self::STATE_INACTIVE,
            $code === 'license_key_replaced' => self::STATE_REPLACED,
            $code === 'license_not_found' => self::STATE_INVALID,
            $code === 'shop_limit_reached' => self::STATE_SHOP_LIMIT,
            default => null,
        };
        if ($status === null) {
            $this->update(['last_checked_at' => time(), 'last_error' => $code], $sealedKey);

            return $previous;
        }
        $updated = $this->update([
            'status' => $status, 'token' => '', 'token_expires_at' => 0,
            'last_checked_at' => time(), 'last_error' => $code,
        ], $sealedKey);

        return $this->recordChange($state, $status, $updated);
    }

    /**
     * @param array<string, mixed> $state
     */
    private function recordChange(array $state, string $status, bool $updated): string
    {
        $previous = (string) $state['status'];
        if ($updated && $status !== $previous) {
            $labels = self::stateLabels();
            $this->eventLog->log(
                'license_status_changed',
                in_array($status, self::USABLE, true) ? EventLog::LOW : EventLog::HIGH,
                (string) __(
                    'License %1: %2 → %3.',
                    (string) $state['key_hint'],
                    (string) ($labels[$previous] ?? $previous),
                    (string) ($labels[$status] ?? $status)
                ),
                ['target' => (string) $state['key_hint'], 'old_value' => $previous, 'new_value' => $status]
            );
        }

        return $status;
    }

    /**
     * @return array<string, mixed>
     */
    private function activationBody(#[\SensitiveParameter] string $key, string $instanceId): array
    {
        return ['licenseKey' => $key, 'instanceId' => $instanceId, 'platform' => self::PLATFORM, 'product' => self::PRODUCT] + $this->environment();
    }

    /**
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    private function checkInBody(array $state): array
    {
        $body = $this->environment() + $this->checkInFields->fields($this->entitlement()['features']);
        if (!empty($state['telemetry_consent'])) {
            $body['telemetry'] = $this->telemetry->collect();
        }

        return $body;
    }

    /**
     * @return array<string, string>
     */
    private function environment(): array
    {
        return array_filter([
            'platformVersion' => substr((string) $this->productMetadata->getVersion(), 0, 255),
            'pluginVersion' => self::VERSION,
            'domain' => (string) $this->installation->host(),
        ], 'strlen');
    }

    /**
     * @param array<string, mixed> $body
     * @param array{sid: string, st: string, pln: string, feat: list<string>, exp: int} $payload
     * @return array<string, mixed>
     */
    private function licenseFields(array $body, #[\SensitiveParameter] string $token, array $payload, string $fallbackHint): array
    {
        $license = is_array($body['license'] ?? null) ? $body['license'] : [];
        $plan = is_array($license['plan'] ?? null) ? $license['plan'] : [];
        $features = is_array($plan['features'] ?? null) ? $plan['features'] : $payload['feat'];
        $features = array_values(array_filter(
            $features,
            static fn ($feature) => is_string($feature) && preg_match('/^[a-z][a-z0-9_]{0,63}$/', $feature) === 1
        ));

        return [
            'key_hint' => self::text($license['keyHint'] ?? null, 64) ?? $fallbackHint,
            'status' => $payload['st'],
            'plan_id' => self::text($plan['id'] ?? $payload['pln'], 32) ?? '',
            'plan_name' => self::text($plan['name'] ?? null, 64) ?? '',
            'shop_limit' => is_int($plan['shopLimit'] ?? null) ? max(0, $plan['shopLimit']) : 0,
            'shops_used' => is_int($license['shopsUsed'] ?? null) ? max(0, $license['shopsUsed']) : 0,
            'features' => $features,
            'licensed_to' => self::text($license['licensedTo'] ?? null, 255) ?? '',
            'paid_until' => self::unixTime($license['paidUntil'] ?? null),
            'grace_until' => self::unixTime($license['graceUntil'] ?? null),
            'token' => $token,
            'token_expires_at' => $payload['exp'],
            'last_checked_at' => time(),
            'last_error' => '',
        ];
    }

    /**
     * @param array<string, mixed> $state
     * @return array{sid: string, st: string, pln: string, feat: list<string>, exp: int}|null
     */
    private function verifiedPayload(array $state): ?array
    {
        if (empty($state['token']) || !in_array((string) ($state['status'] ?? ''), self::USABLE, true)) {
            return null;
        }
        $instanceId = $this->installation->instanceId();
        if ($instanceId === null || !hash_equals($instanceId, (string) ($state['instance_id'] ?? ''))) {
            return null;
        }

        return $this->verify((string) $state['token'], $instanceId);
    }

    /**
     * @param array<string, mixed> $state
     */
    private function moved(array $state): bool
    {
        $instanceId = $this->installation->instanceId();

        return $instanceId !== null && !hash_equals($instanceId, (string) ($state['instance_id'] ?? ''));
    }

    /**
     * @return array{sid: string, st: string, pln: string, feat: list<string>, exp: int}|null
     */
    private function verify(#[\SensitiveParameter] string $token, string $instanceId): ?array
    {
        return AccessToken::verify($token, $this->settings->publicKey(), $instanceId, time());
    }

    /**
     * @param array<string, mixed> $state
     */
    private function save(array $state): void
    {
        $this->store->set(self::STATE_KEY, $state);
        $this->entitlement = null;
    }

    /**
     * @param array<string, mixed> $fields
     */
    private function update(array $fields, string $sealedKey): bool
    {
        $state = $this->state();
        if ($state === [] || !hash_equals((string) $state['license_key'], $sealedKey)) {
            return false;
        }
        $this->save($fields + $state);

        return true;
    }

    private function open(string $sealed): ?string
    {
        try {
            $key = $this->encryptor->decrypt($sealed);
        } catch (\Throwable) {
            return null;
        }

        return is_string($key) && self::normalizeKey($key) !== null ? $key : null;
    }

    private static function hint(string $key): string
    {
        return substr($key, 0, 13) . '-******-******-******';
    }

    private static function text(mixed $value, int $max): ?string
    {
        if (!is_string($value) || trim($value) === '') {
            return null;
        }

        return mb_substr(trim(strip_tags($value)), 0, $max);
    }

    private static function unixTime(mixed $value): int
    {
        if (!is_string($value) || $value === '') {
            return 0;
        }
        $time = strtotime($value);

        return $time === false ? 0 : $time;
    }
}
