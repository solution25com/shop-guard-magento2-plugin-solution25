<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;

/**
 * Asks guard25 cloud whether files are known malware. Only SHA-256 hashes leave the shop, never file content or names.
 */
class ThreatCheck
{
    public const BATCH = 50;
    public const MAX = 500;

    public function __construct(private readonly Services $services)
    {
    }

    /**
     * Verdicts per hash: clean, malicious, suspicious, unknown or pending.
     *
     * @param list<string> $hashes
     * @return array<string, array{verdict: string, malicious: int}>|string Results, or an error message.
     */
    public function check(array $hashes): array|string
    {
        $hashes = array_slice(array_values(array_unique(array_filter(
            array_map(static fn ($h) => strtolower((string) $h), $hashes),
            static fn (string $h) => preg_match('/^[a-f0-9]{64}$/', $h) === 1
        ))), 0, self::MAX);
        $results = [];
        foreach (array_chunk($hashes, self::BATCH) as $batch) {
            $response = $this->services->call('cloud_check', '/v1/threat-check', ['hashes' => $batch], 20);
            if ($response['status'] !== 200) {
                if ($response['status'] !== -1) {
                    $this->services->failed('cloud_check', $response);
                }
                if ($results !== []) {
                    break;
                }

                return $response['status'] === -1
                    ? (string) __('guard25 cloud could not be asked (no active license, not in your plan, or the service is pausing after errors).')
                    : (string) __('guard25 cloud answered with an error: %1', (string) Cloud::errorMessage(Cloud::errorCode($response)));
            }
            $this->services->succeeded('cloud_check');
            $found = is_array($response['body']['results'] ?? null) ? $response['body']['results'] : [];
            foreach ($found as $hash => $result) {
                if (is_string($hash) && preg_match('/^[a-f0-9]{64}$/', $hash) === 1 && is_array($result) && isset($result['verdict'])) {
                    $results[$hash] = [
                        'verdict' => preg_replace('/[^a-z_]/', '', strtolower((string) $result['verdict'])),
                        'malicious' => (int) ($result['malicious'] ?? 0),
                    ];
                }
            }
        }

        return $results;
    }
}
