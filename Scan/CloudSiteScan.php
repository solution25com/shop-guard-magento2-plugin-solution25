<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;

/**
 * Security scan on guard25 cloud (POST /v1/mg/scan/site), as in guard25 for WordPress and Shopware.
 *
 * The shop sends facts (settings, administrators, file names in the public folders, script tags in its content) and
 * guard25 cloud decides what is a problem and how severe it is. The titles and advice are translated in the shop
 * (FindingTexts).
 */
class CloudSiteScan
{
    public const PATH = '/v1/mg/scan/site';
    private const TIMEOUT = 30;

    public function __construct(private readonly Services $services)
    {
    }

    /**
     * @param array<string, mixed> $facts Never empty: an empty PHP array would be sent as a JSON list.
     * @return list<array{check: string, key: string, id: string, severity: string, item: string, itemType: string, params: array<string, string>}>|string
     *         Findings, or an error message when guard25 cloud could not check the facts.
     */
    public function scan(array $facts): array|string
    {
        $response = $this->services->call('security_scan', self::PATH, $facts, self::TIMEOUT);
        if ($response['status'] !== 200) {
            if ($response['status'] !== -1) {
                $this->services->failed('security_scan', $response);
            }

            return $response['status'] === -1
                ? (string) __('guard25 cloud could not be asked (no active license, not in your plan, or the service is pausing after errors).')
                : (string) __('guard25 cloud answered with an error: %1', (string) Cloud::errorMessage(Cloud::errorCode($response)));
        }
        $this->services->succeeded('security_scan');
        $findings = [];
        foreach (is_array($response['body']['findings'] ?? null) ? $response['body']['findings'] : [] as $finding) {
            if (!is_array($finding) || !is_string($finding['id'] ?? null) || !is_string($finding['key'] ?? null)) {
                continue;
            }
            $severity = (string) ($finding['severity'] ?? '');
            $params = [];
            foreach (is_array($finding['params'] ?? null) ? $finding['params'] : [] as $name => $value) {
                if (is_string($name) && is_scalar($value)) {
                    $params[$name] = (string) $value;
                }
            }
            $findings[] = [
                'check' => (string) ($finding['check'] ?? ''),
                'key' => $finding['key'],
                'id' => $finding['id'],
                'severity' => in_array($severity, Findings::ORDER, true) ? $severity : 'high',
                'item' => (string) ($finding['item'] ?? ''),
                'itemType' => (string) ($finding['itemType'] ?? ''),
                'params' => $params,
            ];
        }

        return $findings;
    }
}
