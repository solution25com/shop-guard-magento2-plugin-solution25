<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Solution25\Guard25\EventLog\EventLog;

/**
 * Licensed calls to the server features, their failure back-off, and the stored status
 * of the guard25 cloud services (POST /v1/services/status) shown on the License page.
 */
class Services
{
    public const STATE_KEY = 'services';
    private const MAX_RECIPIENTS = 10;

    private bool $down = false;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Client $client,
        private readonly StateStore $store,
        private readonly EventLog $eventLog
    ) {
    }

    /**
     * Calls a licensed endpoint. Status -1: skipped (no license, not in plan, or backing off).
     *
     * @param array<string, mixed> $body
     * @return array{status: int, body: array<string, mixed>}
     */
    public function call(?string $feature, string $path, array $body, int $timeout = 10): array
    {
        $skipped = ['status' => -1, 'body' => []];
        if ($this->down || !$this->cloud->isLicensed()) {
            return $skipped;
        }
        if ($feature !== null && (!$this->cloud->has($feature) || $this->waiting($feature))) {
            return $skipped;
        }
        $token = $this->cloud->accessToken();
        if ($token === null) {
            return $skipped;
        }
        $response = $this->client->post($path, $body, $token, $timeout);
        if (in_array($response['status'], [401, 403], true) && Cloud::errorCode($response) !== 'feature_not_in_plan') {
            $token = $this->cloud->accessToken(true);
            if ($token === null || ($feature !== null && !$this->cloud->has($feature))) {
                return $response;
            }
            $response = $this->client->post($path, $body, $token, $timeout);
        }
        if ($response['status'] === 0) {
            $this->down = true;
        }

        return $response;
    }

    /**
     * @param array{status: int, body: array<string, mixed>} $response
     */
    public function failed(string $feature, array $response): void
    {
        if ($response['status'] < 0) {
            return;
        }
        $code = Cloud::errorCode($response);
        $wait = match (true) {
            in_array($response['status'], [0, 502, 503, 504], true) => 900,
            $response['status'] === 429 => 1800,
            default => 3600,
        };
        $state = $this->state();
        $known = is_array($state['errors'][$feature] ?? null);
        $state['errors'][$feature] = [
            'code' => $code,
            'since' => $known ? (int) $state['errors'][$feature]['since'] : time(),
            'at' => time(),
            'retry' => time() + $wait,
        ];
        $this->store->set(self::STATE_KEY, $state);
        if (!$known) {
            $names = Cloud::featureNames();
            $this->eventLog->log(
                'cloud_service_failed',
                EventLog::LOW,
                (string) __(
                    '%1: the guard25 service did not accept the request (%2). guard25 tries again later.',
                    (string) ($names[$feature] ?? $feature),
                    (string) Cloud::errorMessage($code)
                ),
                ['feature' => $feature, 'status' => $response['status'], 'code' => $code],
                'guard25'
            );
        }
    }

    public function succeeded(string $feature): void
    {
        $state = $this->state();
        if (isset($state['errors'][$feature])) {
            unset($state['errors'][$feature]);
            $this->store->set(self::STATE_KEY, $state);
        }
    }

    public function waiting(string $feature): bool
    {
        $failure = $this->failure($feature);

        return $failure !== null && $failure['retry'] > time();
    }

    /**
     * @return array{code: string, since: int, at: int, retry: int}|null
     */
    public function failure(string $feature): ?array
    {
        $error = $this->state()['errors'][$feature] ?? null;
        if (!is_array($error)) {
            return null;
        }

        return [
            'code' => (string) ($error['code'] ?? 'unavailable'),
            'since' => (int) ($error['since'] ?? 0),
            'at' => (int) ($error['at'] ?? 0),
            'retry' => (int) ($error['retry'] ?? 0),
        ];
    }

    public function refreshStatus(): bool
    {
        $response = $this->call(null, '/v1/services/status', []);
        if ($response['status'] !== 200) {
            return false;
        }
        $state = $this->state();
        $state['status'] = $this->readStatus($response['body']) + ['at' => time()];
        $this->store->set(self::STATE_KEY, $state);

        return true;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function status(): ?array
    {
        $status = $this->state()['status'] ?? null;

        return is_array($status) ? $status : null;
    }

    /**
     * @param array<string, mixed> $body
     * @return array<string, array<string, mixed>|null>
     */
    private function readStatus(array $body): array
    {
        $section = static fn (string $key): ?array => is_array($body[$key] ?? null) ? $body[$key] : null;

        $uptime = $section('uptime');
        if ($uptime !== null) {
            $uptime = [
                'state' => in_array($uptime['state'] ?? null, ['up', 'down', 'unknown', 'unmonitorable'], true) ? $uptime['state'] : 'unknown',
                'url' => is_string($uptime['url'] ?? null) ? substr($uptime['url'], 0, 255) : '',
                'since' => self::timeOf($uptime['since'] ?? null),
                'checked' => self::timeOf($uptime['lastCheckedAt'] ?? null),
                'day' => self::percent($uptime['uptime24h'] ?? null),
                'week' => self::percent($uptime['uptime7d'] ?? null),
            ];
        }
        $offsite = $section('offsiteLog');
        if ($offsite !== null) {
            $offsite = ['events' => self::countOf($offsite['events'] ?? null), 'last' => self::timeOf($offsite['lastEventAt'] ?? null)];
        }
        $reports = $section('reports');
        if ($reports !== null) {
            $reports = ['sent' => self::timeOf($reports['lastSentAt'] ?? null), 'next' => self::timeOf($reports['nextAt'] ?? null)];
        }
        $vulnerabilities = $section('vulnerabilities');
        if ($vulnerabilities !== null) {
            $vulnerabilities = [
                'checked' => self::timeOf($vulnerabilities['checkedAt'] ?? null),
                'affected' => self::countOf($vulnerabilities['affected'] ?? null),
            ];
        }
        $reputation = $section('ipReputation');
        if ($reputation !== null) {
            $reputation = ['entries' => self::countOf($reputation['entries'] ?? null)];
        }
        $alerts = $section('alerts');
        if ($alerts !== null) {
            $masked = [];
            $recipients = is_array($alerts['recipients'] ?? null) ? array_slice($alerts['recipients'], 0, self::MAX_RECIPIENTS) : [];
            foreach ($recipients as $recipient) {
                if (is_string($recipient) && trim($recipient) !== '') {
                    $masked[] = strip_tags(substr($recipient, 0, 254));
                }
            }
            $alerts = ['recipients' => $masked, 'fallback' => !empty($alerts['fallback'])];
        }

        return [
            'uptime_monitoring' => $uptime,
            'offsite_log' => $offsite,
            'security_reports' => $reports,
            'vulnerability_alerts' => $vulnerabilities,
            'ip_reputation' => $reputation,
            'offsite_alerts' => $alerts,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function state(): array
    {
        $state = $this->store->get(self::STATE_KEY);
        if (!is_array($state['errors'] ?? null)) {
            $state['errors'] = [];
        }

        return $state;
    }

    private static function timeOf(mixed $value): int
    {
        if (!is_string($value) || $value === '') {
            return 0;
        }
        $time = strtotime($value);

        return $time === false ? 0 : $time;
    }

    private static function countOf(mixed $value): ?int
    {
        return is_int($value) && $value >= 0 ? $value : null;
    }

    private static function percent(mixed $value): ?float
    {
        return (is_int($value) || is_float($value)) && $value >= 0 && $value <= 100 ? (float) $value : null;
    }
}
