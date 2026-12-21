<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

use Magento\Framework\App\Filesystem\DirectoryList;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Known vulnerabilities of the installed Composer packages (Magento itself, extensions, libraries), from guard25
 * cloud (Packagist security advisories). Only package names and versions are sent. Modules in app/code have no
 * version, so they cannot be checked.
 */
class Vulnerabilities
{
    public const STATE_KEY = 'vulnerabilities';
    public const MAX_PACKAGES = 3000;
    public const SEVERITIES = ['low', 'medium', 'unknown', 'high', 'critical'];
    private const NAME_PATTERN = '/^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/';

    private int $devPackages = 0;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services,
        private readonly StateStore $state,
        private readonly EventLog $eventLog,
        private readonly DirectoryList $directories
    ) {
    }

    /**
     * Sends the inventory and stores the result. Returns an error message, or null when checked.
     */
    public function check(): ?string
    {
        if (!$this->cloud->has('vulnerability_alerts')) {
            return (string) __('Known vulnerabilities are not in your plan.');
        }
        $inventory = $this->inventory();
        if ($inventory === []) {
            return (string) __('No installed Composer packages were found (vendor/composer/installed.json or composer.lock).');
        }
        $packages = [];
        foreach ($inventory as $name => $version) {
            $packages[] = ['name' => $name, 'version' => $version];
        }
        $response = $this->services->call('vulnerability_alerts', '/v1/vulnerabilities/check', ['packages' => $packages], 30);
        if ($response['status'] !== 200) {
            $this->services->failed('vulnerability_alerts', $response);

            return $response['status'] === -1
                ? (string) __('guard25 cloud could not be asked (no active license, or the service is pausing after errors).')
                : (string) __('guard25 cloud answered with an error: %1', (string) Cloud::errorMessage(Cloud::errorCode($response)));
        }
        $this->services->succeeded('vulnerability_alerts');

        $affected = [];
        foreach (is_array($response['body']['affected'] ?? null) ? $response['body']['affected'] : [] as $advisory) {
            $item = is_array($advisory) ? self::readAdvisory($advisory, $inventory) : null;
            if ($item !== null) {
                $affected[$item['key']] = $item;
            }
        }
        $known = array_column($this->state()['affected'], 'key', 'key');
        $this->state->set(self::STATE_KEY, [
            'checked_at' => time(),
            'packages' => count($packages),
            'dev_packages' => $this->devPackages,
            'unversioned' => $this->unversionedModules(),
            'affected' => array_values($affected),
        ]);
        foreach ($affected as $key => $item) {
            if (!isset($known[$key])) {
                $this->log($item);
            }
        }

        return null;
    }

    /**
     * Stored result; affected sorted by severity, worst first.
     *
     * @return array{checked_at: int, packages: int, dev_packages: int, unversioned: list<string>, affected: list<array<string, string>>}
     */
    public function state(): array
    {
        $state = $this->state->get(self::STATE_KEY);
        $affected = [];
        foreach (is_array($state['affected'] ?? null) ? $state['affected'] : [] as $item) {
            if (is_array($item) && isset($item['key'], $item['package'], $item['version'], $item['title'], $item['severity'], $item['fixed_in'])) {
                $affected[] = array_map('strval', $item);
            }
        }
        usort($affected, static fn (array $a, array $b) => array_search($b['severity'], self::SEVERITIES, true) <=> array_search($a['severity'], self::SEVERITIES, true));

        return [
            'checked_at' => (int) ($state['checked_at'] ?? 0),
            'packages' => (int) ($state['packages'] ?? 0),
            'dev_packages' => (int) ($state['dev_packages'] ?? 0),
            'unversioned' => array_values(array_filter((array) ($state['unversioned'] ?? []), 'is_string')),
            'affected' => $affected,
        ];
    }

    /**
     * Installed packages that the shop runs: name => version. Prefers what is installed
     * (vendor/composer/installed.json) over composer.lock; development packages (require-dev) are left out.
     *
     * @return array<string, string>
     */
    public function inventory(): array
    {
        $root = rtrim($this->directories->getRoot(), '/') . '/';
        $packages = [];
        $dev = [];
        $installed = $this->readJson($root . 'vendor/composer/installed.json');
        if (is_array($installed)) {
            $packages = isset($installed['packages']) && is_array($installed['packages']) ? $installed['packages'] : $installed;
            $dev = is_array($installed['dev-package-names'] ?? null) ? $installed['dev-package-names'] : [];
        }
        if ($packages === []) {
            $lock = $this->readJson($root . 'composer.lock');
            $packages = is_array($lock['packages'] ?? null) ? $lock['packages'] : [];
        }
        $dev = array_flip(array_map(static fn ($n) => strtolower((string) $n), $dev));
        $this->devPackages = 0;
        $runtime = [];
        foreach ($packages as $package) {
            if (is_array($package) && isset($dev[strtolower((string) ($package['name'] ?? ''))])) {
                $this->devPackages++;
                continue;
            }
            $runtime[] = $package;
        }

        return self::normalize($runtime);
    }

    /**
     * @param array<mixed> $packages Composer package entries.
     * @return array<string, string>
     */
    public static function normalize(array $packages): array
    {
        $items = [];
        foreach ($packages as $package) {
            $name = strtolower(trim((string) (is_array($package) ? ($package['name'] ?? '') : '')));
            $version = trim((string) ($package['version'] ?? ''));
            $version = preg_match('/^v\d/i', $version) === 1 ? substr($version, 1) : $version;
            if (count($items) >= self::MAX_PACKAGES || isset($items[$name]) || strlen($name) > 214 || preg_match(self::NAME_PATTERN, $name) !== 1) {
                continue;
            }
            if ($version === '' || strlen($version) > 64 || preg_match('/\s/', $version) === 1 || stripos($version, 'dev-') === 0) {
                continue;
            }
            $items[$name] = $version;
        }
        ksort($items);

        return $items;
    }

    /**
     * The version range part that contains $version gives its upper bound: the first fixed version.
     */
    public static function fixedIn(string $version, string $constraints): string
    {
        foreach (explode('|', $constraints) as $range) {
            $parts = preg_split('/\s*,\s*|\s+/', trim($range), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            $upper = '';
            $match = $parts !== [];
            foreach ($parts as $part) {
                if (preg_match('/^(>=|<=|>|<|==|=|!=)?v?([0-9][0-9A-Za-z.+-]*)$/', $part, $m) !== 1) {
                    $match = false;
                    break;
                }
                $operator = in_array($m[1], ['', '='], true) ? '==' : $m[1];
                if (!version_compare($version, $m[2], $operator)) {
                    $match = false;
                    break;
                }
                if ($operator === '<') {
                    $upper = $m[2];
                }
            }
            if ($match) {
                return $upper;
            }
        }

        return '';
    }

    /**
     * @param array<string, mixed> $advisory
     * @param array<string, string> $inventory
     * @return array<string, string>|null
     */
    public static function readAdvisory(array $advisory, array $inventory): ?array
    {
        $package = strtolower(is_string($advisory['package'] ?? null) ? $advisory['package'] : '');
        if (!isset($inventory[$package])) {
            return null;
        }
        $id = self::text($advisory['advisoryId'] ?? '', 128);
        $title = self::text($advisory['title'] ?? '', 255);
        $severity = strtolower(self::text($advisory['severity'] ?? '', 16));
        $version = self::text($advisory['version'] ?? '', 64) ?: $inventory[$package];
        $link = is_string($advisory['link'] ?? null) && preg_match('#^https://#i', $advisory['link']) === 1 ? mb_substr($advisory['link'], 0, 500) : '';
        $range = self::text($advisory['affectedVersions'] ?? '', 255);

        return [
            'key' => $package . '|' . ($id !== '' ? $id : substr(hash('sha256', $title), 0, 32)),
            'package' => $package,
            'version' => $version,
            'advisory' => $id,
            'title' => $title !== '' ? $title : (string) __('Known vulnerability'),
            'severity' => in_array($severity, self::SEVERITIES, true) ? $severity : 'unknown',
            'cve' => self::text($advisory['cve'] ?? '', 32),
            'link' => $link,
            'affects' => $range,
            'fixed_in' => self::fixedIn($version, $range),
        ];
    }

    /**
     * Modules in app/code: they have no Composer version and cannot be checked.
     *
     * @return list<string>
     */
    private function unversionedModules(): array
    {
        $root = rtrim($this->directories->getRoot(), '/') . '/app/code/';
        $modules = [];
        foreach (glob($root . '*/*/registration.php') ?: [] as $file) {
            $parts = explode('/', substr(dirname($file), strlen($root)));
            if (count($parts) === 2 && $parts[0] !== 'Solution25') {
                $modules[] = $parts[0] . '_' . $parts[1];
            }
        }
        sort($modules);

        return array_slice($modules, 0, 200);
    }

    /**
     * @param array<string, string> $item
     */
    private function log(array $item): void
    {
        $severity = [
            'low' => EventLog::LOW,
            'medium' => EventLog::MEDIUM,
            'critical' => EventLog::CRITICAL,
        ][$item['severity']] ?? EventLog::HIGH;
        $this->eventLog->log(
            'vulnerability_found',
            $severity,
            $item['fixed_in'] !== ''
                ? (string) __('%1 %2 has a known vulnerability: %3. Update to %4 or later.', $item['package'], $item['version'], $item['title'], $item['fixed_in'])
                : (string) __('%1 %2 has a known vulnerability: %3.', $item['package'], $item['version'], $item['title']),
            [
                'package' => $item['package'],
                'severity' => $item['severity'],
                'version' => $item['version'],
                'advisory' => $item['advisory'],
                'cve' => $item['cve'],
                'fixed_in' => $item['fixed_in'],
                'link' => $item['link'],
            ]
        );
    }

    /**
     * @return array<mixed>|null
     */
    private function readJson(string $file): ?array
    {
        if (!is_file($file) || filesize($file) > 50 * 1024 * 1024) {
            return null;
        }
        $data = json_decode((string) file_get_contents($file), true);

        return is_array($data) ? $data : null;
    }

    private static function text(mixed $value, int $max): string
    {
        // No strip_tags(): it would cut version ranges such as ">=2.9.6,<2.10.3" at "<". Output is escaped where shown.
        return is_string($value) ? trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_substr(trim($value), 0, $max))) : '';
    }
}
