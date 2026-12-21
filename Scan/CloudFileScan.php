<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;

/**
 * Malware check on guard25 cloud (POST /v1/mg/scan/files), as in guard25 for WordPress and Shopware.
 *
 * The shop sends path, size and SHA-256 of the files it wants checked. guard25 cloud answers with findings and asks
 * for the content of the files whose fingerprint it has not checked yet; only those are sent, once. The malware
 * signatures stay on guard25 cloud: this module ships none.
 *
 * guard25 cloud also compares Magento's own files with the official release (the shop sends their MD5), and keeps
 * the fingerprints of the shop's PHP and JavaScript files, so it reports new and changed files after the first complete
 * full scan. Neither the release checksums nor that history are in the shop.
 */
class CloudFileScan
{
    public const PATH = '/v1/mg/scan/files';
    public const BATCH = 250;
    /** Content per request; guard25 cloud accepts up to 8 MB. */
    public const CONTENT_BYTES = 5242880;
    private const TIMEOUT = 30;

    public function __construct(private readonly Services $services)
    {
    }

    /**
     * Findings per path, whether Magento's own files are the official ones, and notes about what was not compared.
     *
     * @param array<string, array{size: int, sha256: string, unknownJs?: bool, inBase?: bool, md5?: string, baseMd5?: string}> $files Keyed by path.
     * @param callable(string): ?string $read Content of a path, or null when it cannot be read.
     * @param array{release?: string, scan?: array{id: string, packages: string}} $context The Magento release and
     *        the scan these files belong to.
     * @return array{findings: array<string, list<array{id: string, severity: string, rule: string, name: string, excerpt: string}>>, official: array<string, string>, coverage: list<string>}|string
     *         The answer, or an error message when guard25 cloud could not check the files.
     */
    public function scan(array $files, callable $read, array $context = []): array|string
    {
        $results = ['findings' => [], 'official' => [], 'coverage' => []];
        foreach (array_chunk($files, self::BATCH, true) as $batch) {
            $answer = $this->request($this->entries($batch), $context);
            if (is_string($answer)) {
                return $answer;
            }
            $results = self::merge($results, $answer);
            $wanted = array_values(array_filter($answer['need'], static fn (string $path): bool => isset($batch[$path])));
            foreach ($this->withContent($batch, $wanted, $read) as $entries) {
                $answer = $this->request($entries, $context);
                if (is_string($answer)) {
                    return $answer;
                }
                $results = self::merge($results, $answer);
            }
        }

        return $results;
    }

    /**
     * Adds an answer: a file sent twice (listed, then with its content) keeps the findings of both answers.
     *
     * @param array{findings: array<string, list<array<string, string>>>, official: array<string, string>, coverage: list<string>} $results
     * @param array{findings: array<string, list<array<string, string>>>, official: array<string, string>, coverage: list<string>, need: list<string>} $answer
     * @return array{findings: array<string, list<array<string, string>>>, official: array<string, string>, coverage: list<string>}
     */
    private static function merge(array $results, array $answer): array
    {
        foreach ($answer['findings'] as $path => $findings) {
            $known = $results['findings'][$path] ?? [];
            foreach ($findings as $finding) {
                if (!in_array($finding, $known, true)) {
                    $known[] = $finding;
                }
            }
            $results['findings'][$path] = $known;
        }
        $results['official'] = $answer['official'] + $results['official'];
        $results['coverage'] = array_values(array_unique(array_merge($results['coverage'], $answer['coverage'])));

        return $results;
    }

    /**
     * @param array<string, array{size: int, sha256: string, unknownJs?: bool, inBase?: bool, md5?: string, baseMd5?: string}> $files
     * @return list<array<string, mixed>>
     */
    private function entries(array $files): array
    {
        $entries = [];
        foreach ($files as $path => $file) {
            $entries[] = $this->entry((string) $path, $file);
        }

        return $entries;
    }

    /**
     * @param array{size: int, sha256: string, unknownJs?: bool, inBase?: bool, md5?: string, baseMd5?: string} $file
     * @return array<string, mixed>
     */
    private function entry(string $path, array $file): array
    {
        $entry = ['path' => $path, 'size' => $file['size'], 'sha256' => $file['sha256']];
        if (!empty($file['unknownJs'])) {
            $entry['unknownJs'] = true;
        }
        if (!empty($file['inBase'])) {
            $entry['inBase'] = true;
            foreach (['md5', 'baseMd5'] as $key) {
                if (is_string($file[$key] ?? null) && preg_match('/^[0-9a-f]{32}$/', $file[$key]) === 1) {
                    $entry[$key] = $file[$key];
                }
            }
        }

        return $entry;
    }

    /**
     * The requested files with their content, in requests that stay below the size limit.
     *
     * @param array<string, array{size: int, sha256: string, unknownJs?: bool, inBase?: bool, md5?: string, baseMd5?: string}> $batch
     * @param list<string> $paths
     * @param callable(string): ?string $read
     * @return \Generator<list<array<string, mixed>>>
     */
    private function withContent(array $batch, array $paths, callable $read): \Generator
    {
        $entries = [];
        $bytes = 0;
        foreach ($paths as $path) {
            $content = $read($path);
            if ($content === null || strlen($content) > self::CONTENT_BYTES) {
                continue;
            }
            if ($entries !== [] && $bytes + strlen($content) > self::CONTENT_BYTES) {
                yield $entries;
                $entries = [];
                $bytes = 0;
            }
            // The fingerprint of what is sent, in case the file changed since it was listed.
            $file = ['size' => strlen($content), 'sha256' => hash('sha256', $content), 'md5' => hash('md5', $content)] + $batch[$path];
            $entries[] = $this->entry($path, $file) + ['content' => base64_encode($content)];
            $bytes += strlen($content);
        }
        if ($entries !== []) {
            yield $entries;
        }
    }

    /**
     * @param list<array<string, mixed>> $entries
     * @param array{release?: string, scan?: array{id: string, packages: string}} $context
     * @return array{findings: array<string, list<array<string, string>>>, official: array<string, string>, coverage: list<string>, need: list<string>}|string
     */
    private function request(array $entries, array $context): array|string
    {
        $body = ['files' => $entries];
        if (isset($context['release']) && preg_match('/^2\.\d{1,2}\.\d{1,2}(-p\d{1,3})?$/', $context['release']) === 1) {
            $body['release'] = $context['release'];
        }
        if (isset($context['scan'])) {
            $body['scan'] = $context['scan'];
        }
        $response = $this->services->call('malware_scan', self::PATH, $body, self::TIMEOUT);
        if ($response['status'] !== 200) {
            if ($response['status'] !== -1) {
                $this->services->failed('malware_scan', $response);
            }

            return $response['status'] === -1
                ? (string) __('guard25 cloud could not be asked (no active license, not in your plan, or the service is pausing after errors).')
                : (string) __('guard25 cloud answered with an error: %1', (string) Cloud::errorMessage(Cloud::errorCode($response)));
        }
        $this->services->succeeded('malware_scan');
        $findings = [];
        $official = [];
        $need = [];
        foreach (is_array($response['body']['files'] ?? null) ? $response['body']['files'] : [] as $verdict) {
            if (!is_array($verdict) || !is_string($verdict['path'] ?? null)) {
                continue;
            }
            $path = $verdict['path'];
            if (!empty($verdict['needContent'])) {
                $need[] = $path;
            }
            if (in_array($verdict['official'] ?? null, ['same', 'modified'], true)) {
                $official[$path] = $verdict['official'];
            }
            $findings[$path] = [];
            foreach (is_array($verdict['findings'] ?? null) ? $verdict['findings'] : [] as $finding) {
                if (!is_array($finding) || !is_string($finding['id'] ?? null)) {
                    continue;
                }
                $severity = (string) ($finding['severity'] ?? '');
                $findings[$path][] = [
                    'id' => $finding['id'],
                    'severity' => in_array($severity, Findings::ORDER, true) ? $severity : 'high',
                    'rule' => (string) ($finding['rule'] ?? ''),
                    'name' => (string) ($finding['name'] ?? ''),
                    'excerpt' => (string) ($finding['excerpt'] ?? ''),
                ];
            }
        }

        $coverage = [];
        foreach (is_array($response['body']['coverage'] ?? null) ? $response['body']['coverage'] : [] as $note) {
            if (is_array($note) && is_string($note['code'] ?? null)) {
                $coverage[] = $note['code'];
            }
        }

        return ['findings' => $findings, 'official' => $official, 'coverage' => $coverage, 'need' => $need];
    }
}
