<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Event\ManagerInterface as EventManager;
use Magento\Framework\Lock\LockManagerInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Firewall\EarlyFirewall;
use Solution25\Guard25\Passwords\WeakPasswordAudit;
use Solution25\Guard25\Support\Quiet;

/**
 * Security and malware scan.
 *
 * A scan is a job that runs in steps of a few seconds, so it works on any hosting: from cron (full scan daily,
 * quick scan hourly), from the Scan page (the browser asks for one step after the other) and from the CLI.
 *
 * Full scan:  every file under the Magento folder that can carry code is checked against the malware signatures
 *             on guard25 cloud (CloudFileScan: the shop sends fingerprints, and content only when asked); PHP
 *             where only media belongs; then server setup, public files, admin accounts and
 *             API integrations, weak passwords, injected scripts (Magecart) and known vulnerabilities.
 * Quick scan: only files that are new or changed since the last scan, plus the fast checks.
 *
 * File integrity runs on guard25 cloud too: it compares Magento's own files with the official release, and keeps the
 * fingerprints of the shop's PHP and JavaScript files, so after the first complete full scan a file that is new or
 * changed is reported until someone marks that version of it as reviewed. Changes inside vendor/ that come with a
 * Composer update are summarised instead of listed one by one. The table guard25_scan_file only remembers size, time
 * and fingerprint of each file, so a quick scan knows which files to look at again.
 */
class Scanner
{
    public const JOB_KEY = 'scan_job';
    public const LAST_KEY = 'scan_last';
    public const SEQ_KEY = 'scan_seq';
    /** The last full scan whose every file guard25 cloud saw: from then on it lists new and changed files. */
    public const HISTORY_KEY = 'scan_file_history';
    public const MAX_FILES = 300000;
    public const EVENT = 'guard25_scan_finished';

    private const LOCK = 'guard25_scan';
    private const TABLE = 'guard25_scan_file';
    private const CHUNK = 250;
    /** Longest path guard25 cloud and the guard25_scan_file table take. */
    private const MAX_PATH = 1024;
    private const SKIP_NAMES = ['node_modules', '.git', '.svn', '.hg', '.idea', '.ddev'];
    private const SKIP_DIRS = ['generated', 'var', 'pub/media/catalog/product/cache', 'pub/static/_cache', 'dev/tests'];
    private const COMPOSER_FILE = 'vendor/composer/installed.json';
    private const BASE_PACKAGE = 'vendor/magento/magento2-base/';
    /** Test fixtures and documentation inside vendor/ (never loaded by the shop, full of attack samples). */
    private const VENDOR_SKIP_NAMES = ['tests', 'Tests', 'test', 'Test', '_files', 'fixtures', 'Fixtures', 'testsuite', 'docs', 'doc'];

    public function __construct(
        private readonly Cloud $cloud,
        private readonly CloudFileScan $cloudScan,
        private readonly StateStore $state,
        private readonly Findings $findings,
        private readonly SiteChecks $siteChecks,
        private readonly ThreatCheck $threatCheck,
        private readonly Vulnerabilities $vulnerabilities,
        private readonly WeakPasswordAudit $passwords,
        private readonly ResourceConnection $resource,
        private readonly DirectoryList $directories,
        private readonly LockManagerInterface $locks,
        private readonly EventLog $eventLog,
        private readonly EventManager $events,
        private readonly EarlyFirewall $firewall
    ) {
    }

    /**
     * Whether this shop may scan at all. Always: the weak password check is free and runs in the shop, as in guard25
     * for WordPress, because password hashes never leave the shop.
     */
    public function available(): bool
    {
        return true;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function job(): ?array
    {
        $job = $this->state->get(self::JOB_KEY);

        return !empty($job['id']) ? $job : null;
    }

    /**
     * Summary of the last finished scan, or null.
     *
     * @return array<string, mixed>|null
     */
    public function last(): ?array
    {
        $last = $this->state->get(self::LAST_KEY);

        return !empty($last['id']) ? $last : null;
    }

    /**
     * Starts a scan unless one is running (a job that has not moved for 30 minutes is replaced).
     *
     * @param string $trigger schedule, admin or cli
     * @return array<string, mixed>
     */
    public function start(string $type, string $trigger): array
    {
        $running = $this->job();
        if ($running !== null && (int) $running['touched'] > time() - 1800) {
            return $running;
        }
        $type = $type === 'quick' ? 'quick' : 'full';
        $id = (int) ($this->state->get(self::SEQ_KEY)['id'] ?? 0) + 1;
        $steps = [];
        if ($this->cloud->has('malware_scan')) {
            $steps[] = 'files';
            if ($this->cloud->has('cloud_check')) {
                $steps[] = 'threats';
            }
        }
        if ($this->cloud->has('security_scan')) {
            $steps[] = 'server';
            $steps[] = 'users';
            if ($type === 'full') {
                $steps[] = 'public_files';
                $steps[] = 'content';
            }
        }
        if ($type === 'full') {
            $steps[] = 'passwords';
        }
        if ($this->cloud->has('vulnerability_alerts')) {
            $steps[] = 'vulnerabilities';
        }
        $steps[] = 'finish';

        $job = [
            'id' => $id,
            'type' => $type,
            'trigger' => in_array($trigger, ['schedule', 'admin', 'cli'], true) ? $trigger : 'admin',
            'started' => time(),
            'touched' => time(),
            'steps' => $steps,
            'step' => 0,
            'cursor' => null,
            // The scan as guard25 cloud knows it: unique, so a reset of the shop's counter cannot repeat an id.
            'scan_ref' => $id . '-' . time(),
            'release' => null,
            'packages' => null,
            'cloud_asked' => false,
            'vendor_changes' => 0,
            'files' => 0,
            'read' => 0,
            'suspects' => [],
            'new' => [],
            'checks' => [],
            'coverage' => [],
        ];
        $this->state->set(self::SEQ_KEY, ['id' => $id]);
        $this->state->set(self::JOB_KEY, $job);

        return $job;
    }

    /**
     * Runs the job for up to $seconds. Returns the progress; 'done' once the scan finished.
     *
     * @return array<string, mixed>
     */
    public function step(int $seconds = 10): array
    {
        $job = $this->job();
        if ($job === null) {
            return $this->progress(null);
        }
        if (!$this->locks->lock(self::LOCK, 0)) {
            return $this->progress($job);
        }
        try {
            $deadline = microtime(true) + max(2, $seconds);
            if (function_exists('set_time_limit')) {
                Quiet::call(static fn () => set_time_limit($seconds + 60));
            }
            $job = $this->job() ?? $job;
            while (microtime(true) < $deadline && $job['step'] < count($job['steps'])) {
                $name = (string) $job['steps'][$job['step']];
                $finished = match ($name) {
                    'files' => $this->stepFiles($job, $deadline),
                    'threats' => $this->stepThreats($job),
                    'server' => $this->stepSite($job, 'server', $this->siteChecks->server()),
                    'users' => $this->stepSite($job, 'users', $this->siteChecks->users()) && $this->noteCapped($job, 'users'),
                    'public_files' => $this->stepSite($job, 'public_files', $this->siteChecks->publicFiles()),
                    'passwords' => $this->stepPasswords($job, $deadline),
                    'content' => $this->stepSite($job, 'content', $this->siteChecks->content()) && $this->noteCapped($job, 'content'),
                    'vulnerabilities' => $this->stepVulnerabilities($job),
                    default => $this->stepFinish($job),
                };
                $job['touched'] = time();
                if (!$finished) {
                    continue;
                }
                if ($name !== 'finish') {
                    $job['checks'][] = $name;
                }
                $job['step']++;
                $job['cursor'] = null;
                if ($name === 'finish') {
                    $this->state->delete(self::JOB_KEY);

                    return $this->progress(null);
                }
            }
            $this->state->set(self::JOB_KEY, $job);

            return $this->progress($job);
        } finally {
            $this->locks->unlock(self::LOCK);
        }
    }

    /**
     * Starts (unless running) and runs a scan to the end: for the CLI.
     *
     * @param callable(array<string, mixed>): void|null $onProgress
     * @return array<string, mixed>
     */
    public function runToEnd(string $type, string $trigger, ?callable $onProgress = null): array
    {
        $this->start($type, $trigger);
        do {
            $progress = $this->step(20);
            if ($onProgress !== null) {
                $onProgress($progress);
            }
        } while (empty($progress['done']) && $this->job() !== null);

        return $progress;
    }

    /**
     * Cron: continues a running scan, otherwise starts the daily full or the hourly quick scan.
     */
    public function scheduled(bool $automatic, int $seconds = 50): void
    {
        if ($this->job() !== null) {
            $this->step($seconds);

            return;
        }
        if (!$automatic || !$this->available()) {
            return;
        }
        $last = $this->last();
        $lastFull = (int) ($this->state->get(self::LAST_KEY)['last_full'] ?? 0);
        if ($lastFull < time() - 86400) {
            $this->start('full', 'schedule');
        } elseif ($last !== null && (int) $last['finished'] < time() - 3600) {
            $this->start('quick', 'schedule');
        } else {
            return;
        }
        $this->step($seconds);
    }

    /**
     * @param array<string, mixed>|null $job
     * @return array<string, mixed>
     */
    public function progress(?array $job): array
    {
        if ($job === null) {
            return ['done' => true, 'running' => false, 'last' => $this->last()];
        }
        $names = [
            'files' => __('Checking files'),
            'threats' => __('Asking guard25 cloud about suspicious files'),
            'server' => __('Checking server and Magento setup'),
            'users' => __('Checking admin accounts and API access'),
            'public_files' => __('Looking for exposed files'),
            'passwords' => __('Testing for weak passwords'),
            'content' => __('Looking for injected scripts'),
            'vulnerabilities' => __('Checking known vulnerabilities'),
            'finish' => __('Finishing'),
        ];
        $step = (string) ($job['steps'][$job['step']] ?? 'finish');

        return [
            'done' => false,
            'running' => true,
            'type' => $job['type'],
            'phase' => (string) ($names[$step] ?? $step),
            'step' => (int) $job['step'] + 1,
            'steps' => count($job['steps']),
            'files' => (int) $job['files'],
            'new' => count($job['new']),
        ];
    }

    /**
     * Records a finding and remembers new ones for the summary and alerts.
     *
     * @param array<string, mixed> $job
     */
    private function found(array &$job, string $check, string $key, string $severity, string $title, string $detail, string $item = '', string $itemType = ''): void
    {
        if ($this->findings->report((int) $job['id'], $check, $key, $severity, $title, $detail, $item, $itemType) && count($job['new']) < 100) {
            $job['new'][] = ['severity' => $severity, 'title' => $title, 'item' => $item];
        }
    }

    /**
     * @param array<string, mixed> $job
     * @param list<array{0: string, 1: string, 2: string, 3: string, 4: string, 5: string, 6: string}> $found
     */
    private function stepFindings(array &$job, array $found): bool
    {
        foreach ($found as [$check, $key, $severity, $title, $detail, $item, $type]) {
            $this->found($job, $check, $key, $severity, $title, $detail, $item, $type);
        }

        return true;
    }

    /**
     * Records the findings of a security scan check. When guard25 cloud could not answer, the check's earlier
     * findings stay open: nothing is known to be fixed.
     *
     * @param array<string, mixed> $job
     * @param list<array{0: string, 1: string, 2: string, 3: string, 4: string, 5: string, 6: string}> $found
     */
    private function stepSite(array &$job, string $check, array $found): bool
    {
        $this->stepFindings($job, $found);
        $error = $this->siteChecks->error();
        if ($error !== null) {
            $job['failed'] = array_values(array_unique([...(array) ($job['failed'] ?? []), $check]));
            $names = [
                'server' => __('Server and Magento setup'),
                'users' => __('Admin accounts and API access'),
                'public_files' => __('Exposed files'),
                'content' => __('Injected scripts'),
            ];
            $job['coverage'][] = (string) __('%1 were not checked: %2 Earlier findings stay open.', $names[$check] ?? $check, $error);
        }

        return true;
    }

    /*
     * Files
     */

    /**
     * Walks the Magento folder in a fixed order and checks the files after the cursor.
     *
     * @param array<string, mixed> $job
     */
    private function stepFiles(array &$job, float $deadline): bool
    {
        $root = $this->root();
        if ($job['release'] === null) {
            $job['release'] = $this->release($root);
        }
        if (($job['packages'] ?? null) === null) {
            $job['packages'] = $this->packagesHash($root);
        }
        $cursor = is_string($job['cursor']) && $job['cursor'] !== '' ? explode('/', $job['cursor']) : [];
        $chunk = [];
        foreach ($this->walk($root, '', $cursor) as $relative) {
            if (!mb_check_encoding($relative, 'UTF-8') || strlen($relative) > self::MAX_PATH) {
                // Cannot be sent to guard25 cloud or stored; a name like that has no place in a Magento shop.
                $shown = mb_strimwidth(mb_scrub($relative, 'UTF-8'), 0, 300, '…');
                $this->found($job, 'malware', 'name:' . sha1($relative), 'high', (string) __('File name that cannot be checked'), (string) __('The file %1 has a name that is not valid UTF-8 or is longer than %2 characters, so it cannot be checked. Magento never creates names like that; attackers use them to hide files from scanners. Find the file over SSH or SFTP, check it and delete it unless you know what it is.', $shown, self::MAX_PATH));
                continue;
            }
            $chunk[] = $relative;
            if (count($chunk) >= self::CHUNK) {
                $this->checkFiles($job, $root, $chunk);
                $job['cursor'] = end($chunk);
                $chunk = [];
                if ($job['files'] >= self::MAX_FILES) {
                    $job['coverage'][] = (string) __('The scan stopped after %1 files.', self::MAX_FILES);

                    return true;
                }
                if (microtime(true) >= $deadline) {
                    return false;
                }
            }
        }
        if ($chunk !== []) {
            $this->checkFiles($job, $root, $chunk);
        }

        return true;
    }

    /**
     * Files below $dir in sorted order, skipping everything up to and including the cursor path.
     *
     * @param list<string> $after Cursor path split into segments.
     * @return \Generator<string>
     */
    private function walk(string $root, string $dir, array $after): \Generator
    {
        $entries = Quiet::call(static fn () => scandir($root . $dir));
        if ($entries === false) {
            return;
        }
        $first = $after[0] ?? null;
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..' || ($first !== null && strcmp($entry, $first) < 0)) {
                continue;
            }
            $path = $dir === '' ? $entry : $dir . '/' . $entry;
            $full = $root . $path;
            if (is_link($full)) {
                // Symlinks point to files the scan reaches anyway (pub/static in developer mode), or out of the shop.
                continue;
            }
            if (is_dir($full)) {
                if (in_array($entry, self::SKIP_NAMES, true) || in_array($path, self::SKIP_DIRS, true)
                    || (str_starts_with($path, 'vendor/') && in_array($entry, self::VENDOR_SKIP_NAMES, true))) {
                    continue;
                }
                yield from $this->walk($root, $path, $entry === $first ? array_slice($after, 1) : []);
                continue;
            }
            if ($entry === $first && count($after) === 1) {
                continue;
            }
            yield $path;
        }
    }

    /**
     * Checks a chunk of files: the shop finds the files that are new or changed since its last scan, and guard25 cloud
     * checks them against the malware signatures, the official Magento release and the shop's file history, none of
     * which reach the shop.
     *
     * @param array<string, mixed> $job
     * @param list<string> $paths
     */
    private function checkFiles(array &$job, string $root, array $paths): void
    {
        $known = $this->known($paths);
        $files = [];
        foreach ($paths as $relative) {
            $file = $this->inspect($job, $root, $relative, $known[sha1($relative)] ?? null);
            if ($file !== null) {
                $files[$relative] = $file;
            }
        }
        $cloud = $this->cloudFindings($job, $root, $files);
        $rows = [];
        foreach ($files as $relative => $file) {
            $relative = (string) $relative;
            if ($cloud === null && $file['asked']) {
                // guard25 cloud did not see it: not remembered, so the next quick scan looks at it again.
                continue;
            }
            $rows[] = $this->conclude($job, $root, $relative, $file, $cloud['findings'][$relative] ?? [], $cloud['official'][$relative] ?? null);
        }
        if ($rows !== []) {
            $this->resource->getConnection()->insertOnDuplicate($this->table(), $rows, ['path', 'sha256', 'size', 'mtime', 'scan_id']);
        }
    }

    /**
     * The local part of the check of one file. Returns what the rest of the check needs, or null when the file is
     * unchanged in a quick scan or gone.
     *
     * @param array<string, mixed> $job
     * @param array<string, mixed>|null $known
     * @return array{size: int, mtime: int, type: string, changed: bool, known: array<string, mixed>|null, md5: string, baseMd5: string, hash: string, asked: bool}|null
     */
    private function inspect(array &$job, string $root, string $relative, ?array $known): ?array
    {
        $path = $root . $relative;
        $size = Quiet::call(static fn () => filesize($path));
        if ($size === false) {
            return null;
        }
        $job['files']++;
        $mtime = (int) Quiet::call(static fn () => filemtime($path));
        $type = FileTypes::type($relative);
        $changed = $known === null || (int) $known['size'] !== $size || (int) $known['mtime'] !== $mtime;
        if ($job['type'] === 'quick' && !$changed) {
            return null;
        }
        $file = [
            'size' => (int) $size,
            'mtime' => $mtime,
            'type' => $type,
            'changed' => $changed,
            'known' => $known,
            'md5' => '',
            'baseMd5' => $this->baseMd5($root, $relative),
            'hash' => '',
            'asked' => false,
        ];
        if ($file['baseMd5'] !== '') {
            // Magento ships this file: guard25 cloud compares it with the official release.
            $file['md5'] = $this->md5WithoutFirewall($path, $relative);
        }

        return $file;
    }

    /**
     * Asks guard25 cloud about the files worth checking. A failure is noted in the scan's coverage once and the
     * scan goes on with the local checks.
     *
     * @param array<string, mixed> $job
     * @param array<string, array<string, mixed>> $files
     * @return array{findings: array<string, list<array<string, string>>>, official: array<string, string>, coverage: list<string>}|null
     *         guard25 cloud's answer, or null when it could not be asked.
     */
    private function cloudFindings(array &$job, string $root, array &$files): ?array
    {
        $ask = [];
        foreach ($files as $relative => &$file) {
            $relative = (string) $relative;
            if ($file['baseMd5'] === '' && !$this->worthAsking($relative, $file)) {
                continue;
            }
            if ($file['hash'] === '') {
                $path = $root . $relative;
                $file['hash'] = (string) Quiet::call(static fn () => hash_file('sha256', $path));
            }
            if ($file['hash'] === '') {
                continue;
            }
            $ask[$relative] = [
                'size' => $file['size'],
                'sha256' => $file['hash'],
                'unknownJs' => $file['type'] === 'js' && !FileTypes::packaged($relative),
                'inBase' => $file['baseMd5'] !== '',
                'md5' => $file['md5'],
                'baseMd5' => $file['baseMd5'],
            ];
            $file['asked'] = true;
        }
        unset($file);
        if ($ask === []) {
            return ['findings' => [], 'official' => [], 'coverage' => []];
        }
        if (!empty($job['cloud_failed'])) {
            return null;
        }
        $read = function (string $relative) use (&$job, $root): ?string {
            if (FileTypes::sensitive($relative)) {
                // Credentials and customer data: guard25 cloud only ever gets the fingerprint.
                return null;
            }
            $content = Quiet::call(static fn () => file_get_contents($root . $relative));
            if (!is_string($content) || (FileTypes::type($relative) === 'other' && !FileTypes::mayCarryCode($content))) {
                // Data, not code: nothing a malware signature could find, so it stays in the shop.
                return null;
            }
            $job['read']++;

            return $content;
        };
        $history = $this->state->get(self::HISTORY_KEY);
        $context = ['scan' => [
            'id' => (string) $job['scan_ref'],
            'packages' => (string) $job['packages'],
            // Until one full scan sent every file, guard25 cloud only records them: nothing is "new" yet.
            'baseline' => empty($history['scan']),
            'previousPackages' => (string) ($history['packages'] ?? ''),
        ]];
        if (is_string($job['release']) && $job['release'] !== '') {
            $context['release'] = $job['release'];
        }
        $result = $this->cloudScan->scan($ask, $read, $context);
        if (is_string($result)) {
            $job['cloud_failed'] = true;
            $job['coverage'][] = (string) __('The malware check on guard25 cloud stopped: %1 The other checks ran.', $result);

            return null;
        }
        $job['cloud_asked'] = true;
        if (in_array('release_unavailable', $result['coverage'], true)) {
            $job['coverage'][] = (string) __('Magento\'s own files were compared with the copy in vendor/magento/magento2-base: guard25 cloud could not load Magento %1 from GitHub yet.', (string) $job['release']);
        }

        return $result;
    }

    /**
     * @param array<string, mixed> $file
     */
    private function worthAsking(string $relative, array $file): bool
    {
        return $file['type'] === 'php'
            || FileTypes::worthChecking($relative, (int) $file['size'])
            || (str_starts_with($relative, 'pub/') && preg_match('/\.(?:php\d?|phtml|phar)\./i', basename($relative)) === 1);
    }

    /**
     * Reports what guard25 cloud found, and returns the file's row for the next quick scan.
     *
     * @param array<string, mixed> $job
     * @param array<string, mixed> $file
     * @param list<array<string, string>> $found From guard25 cloud.
     * @param string|null $official From guard25 cloud: whether Magento's own file is the official one.
     * @return array<string, mixed>
     */
    private function conclude(array &$job, string $root, string $relative, array $file, array $found, ?string $official): array
    {
        $row = [
            'path_hash' => sha1($relative),
            'path' => $relative,
            'sha256' => $file['hash'],
            'size' => $file['size'],
            'mtime' => $file['mtime'],
            'scan_id' => (int) $job['id'],
        ];
        if ($official === 'same') {
            // Magento's official file: earlier changes to it are undone.
            if ($file['changed'] && $file['known'] !== null) {
                $this->findings->fixItem('files', $relative);
                $this->findings->fixItem('malware', $relative);
            }

            return $row;
        }
        $suspect = false;
        $signature = null;
        $history = null;
        foreach ($found as $finding) {
            if (in_array($finding['id'], ['files.new', 'files.changed', 'files.package_update'], true)) {
                $history = $finding['id'];
                continue;
            }
            $suspect = true;
            switch ($finding['id']) {
                case 'release.modified':
                    $this->found($job, 'malware', 'modified:' . $relative . ':' . $file['hash'], $finding['severity'], (string) __('Magento file differs from the installed Magento release'), (string) __('This file is not the same as in the official Magento %1 release. Attackers change Magento\'s entry points and .htaccess files to hide backdoors. If nobody on your team changed it on purpose, restore it: composer install (or copy the file from vendor/magento/magento2-base), then run a full scan again.', (string) $job['release']), $relative, 'file');
                    break;
                case 'location.media_php':
                    $this->found($job, 'malware', 'media-php:' . $relative, 'critical', (string) __('PHP file in %1', str_starts_with($relative, 'pub/media/') ? 'pub/media' : 'pub/static'), (string) __('This folder is for images, uploads and static files. A PHP file there is the most common sign of a hacked shop: it lets an attacker run code through the browser. Delete it and find out how it got there.'), $relative, 'file');
                    break;
                case 'location.pub_php':
                    $this->found($job, 'malware', 'pub-php:' . $relative, 'high', (string) __('Unknown PHP file in pub/'), (string) __('Magento has only a few PHP entry points in pub/ (index.php, get.php, static.php, health_check.php, cron.php). Every other PHP file there can be opened in the browser. Delete it unless you know what it is.'), $relative, 'file');
                    break;
                case 'location.root_php':
                    $this->found($job, 'malware', 'root-php:' . $relative, 'medium', (string) __('Unknown PHP file in the Magento folder'), (string) __('It is not part of Magento. Leftover tools and backdoors often sit here. Delete it unless you know what it is.'), $relative, 'file');
                    break;
                case 'location.double_extension':
                    $this->found($job, 'malware', 'double-ext:' . $relative, 'high', (string) __('File disguised with a double extension'), (string) __('A name like image.php.jpg is used to slip PHP code past upload filters. Some servers run it as PHP. Delete it unless you know what it is.'), $relative, 'file');
                    break;
                default:
                    if ($signature === null || self::rank($finding['severity']) < self::rank($signature['severity'])) {
                        $signature = $finding;
                    }
            }
        }
        if ($signature !== null) {
            $eicar = $signature['rule'] === 'EICAR-Test-File';
            $this->found(
                $job,
                'malware',
                'sig:' . $relative . ':' . $file['hash'],
                $signature['severity'],
                (string) __('Malware found: %1', $signature['name'] !== '' ? $signature['name'] : $signature['rule']),
                $eicar
                    ? (string) __('This is the harmless antivirus test file (EICAR). It proves that the malware scan works. Delete it.')
                    : (string) __('This file contains code that matches known malware. Do not open it in the browser. Check it with your developer or host, delete it or replace it with a clean copy, change all passwords and find out how it got there.'),
                $relative,
                'file'
            );
        }

        // New or changed since the last scan, by guard25 cloud's history (unless already reported above).
        $hash = $file['hash'];
        $type = $file['type'];
        $ownLoader = $this->isOwnLoader($root, $relative);
        if ($ownLoader) {
            // Shops scanned before guard25 knew its own loader may still have a finding about it.
            $this->findings->fixItem('files', $relative);
        }
        if (!$suspect && $history !== null && !$ownLoader) {
            if ($history === 'files.package_update') {
                $job['vendor_changes']++;
            } else {
                // A new file that nobody reviewed yet stays "new" when it changes again.
                $before = (string) ($file['known']['sha256'] ?? '');
                $new = $history === 'files.new' || $this->findings->isOpen('files', 'new:' . $relative . ':' . $before)
                    || $this->findings->isOpen('files', 'new:' . $relative);
                // One open finding per file: a later change replaces the earlier one (and still counts as new).
                $this->findings->fixItem('files', $relative);
                $this->found(
                    $job,
                    'files',
                    ($new ? 'new:' : 'changed:') . $relative . ':' . $hash,
                    'medium',
                    $new ? (string) __('New %1 file since the last scan', $type === 'php' ? 'PHP' : 'JavaScript') : (string) __('%1 file changed since the last scan', $type === 'php' ? 'PHP' : 'JavaScript'),
                    $new
                        ? (string) __('Fine if you or a developer installed or deployed something. If nobody did, an attacker may have added it. Mark it as reviewed when you know where it comes from.')
                        : (string) __('Fine if you or a developer changed it. If nobody did, the shop may be compromised: attackers change templates and scripts to steal card data. Mark it as reviewed when you know the change.'),
                    $relative,
                    'file'
                );
                $suspect = true;
            }
        }

        if ($suspect && count($job['suspects']) < ThreatCheck::MAX) {
            $path = $root . $relative;
            $job['suspects'][$relative] = $hash !== '' ? $hash : (string) Quiet::call(static fn () => hash_file('sha256', $path));
        }

        return $row;
    }

    /**
     * Position of a severity in Findings::ORDER (0 is the worst); unknown severities come last.
     */
    private static function rank(string $severity): int
    {
        $rank = array_search($severity, Findings::ORDER, true);

        return $rank === false ? count(Findings::ORDER) : (int) $rank;
    }

    /**
     * MD5 of Magento's own copy of a file outside vendor/ (magento2-base maps onto the Magento folder), or '' when
     * Magento ships no such file.
     */
    private function baseMd5(string $root, string $relative): string
    {
        if (str_starts_with($relative, 'vendor/')) {
            return '';
        }
        $base = $root . self::BASE_PACKAGE . $relative;

        return is_file($base) ? (string) Quiet::call(static fn () => hash_file('md5', $base)) : '';
    }

    /**
     * Version of magento/magento2-base, which guard25 cloud compares Magento's own files with, or '' when unknown.
     */
    private function release(string $root): string
    {
        $file = $root . self::COMPOSER_FILE;
        if (!is_file($file) || (int) filesize($file) > 50 * 1024 * 1024) {
            return '';
        }
        $installed = json_decode((string) Quiet::call(static fn () => file_get_contents($file)), true);
        $packages = is_array($installed) ? (is_array($installed['packages'] ?? null) ? $installed['packages'] : $installed) : [];
        foreach ($packages as $package) {
            if (is_array($package) && ($package['name'] ?? null) === 'magento/magento2-base' && is_string($package['version'] ?? null)) {
                return ltrim($package['version'], 'v');
            }
        }

        return '';
    }

    /**
     * MD5 of one of Magento's own files as Magento shipped it: without the block guard25's firewall adds to
     * .user.ini or .htaccess, which would otherwise read as a change to Magento's file.
     */
    private function md5WithoutFirewall(string $path, string $relative): string
    {
        $name = basename($relative);
        if ($name !== '.user.ini' && $name !== '.htaccess') {
            return (string) Quiet::call(static fn () => hash_file('md5', $path));
        }
        $content = Quiet::call(static fn () => file_get_contents($path));
        if (!is_string($content)) {
            return '';
        }
        $content = EarlyFirewall::stripBlock($content, EarlyFirewall::BEGIN, EarlyFirewall::END);

        return hash('md5', EarlyFirewall::stripBlock($content, EarlyFirewall::HT_BEGIN, EarlyFirewall::HT_END));
    }

    /**
     * Whether the file is guard25's own firewall loader, exactly as guard25 writes it.
     */
    private function isOwnLoader(string $root, string $relative): bool
    {
        if ($relative !== EarlyFirewall::LOADER) {
            return false;
        }
        $content = Quiet::call(static fn () => file_get_contents($root . $relative));

        return is_string($content) && in_array($content, $this->firewall->loaderContents(), true);
    }

    /**
     * SHA-256 of the installed Composer packages list, so guard25 cloud can tell changes in vendor/ that came with a
     * Composer update.
     */
    private function packagesHash(string $root): string
    {
        $file = $root . self::COMPOSER_FILE;

        return is_file($file) ? (string) Quiet::call(static fn () => hash_file('sha256', $file)) : '';
    }

    /**
     * Baseline rows of some paths, keyed by path hash.
     *
     * @param list<string> $paths
     * @return array<string, array<string, mixed>>
     */
    private function known(array $paths): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->table(), ['path_hash', 'sha256', 'size', 'mtime'])
                ->where('path_hash IN (?)', array_map('sha1', $paths))
        );

        return array_column($rows, null, 'path_hash');
    }

    /*
     * Other checks
     */

    /**
     * Asks guard25 cloud about the hashes of suspicious files.
     *
     * @param array<string, mixed> $job
     */
    private function stepThreats(array &$job): bool
    {
        $suspects = array_filter((array) $job['suspects'], static fn ($h) => is_string($h) && $h !== '');
        if ($suspects === []) {
            return true;
        }
        $results = $this->threatCheck->check(array_values($suspects));
        if (is_string($results)) {
            $job['coverage'][] = (string) __('The cloud threat check did not run: %1', $results);

            return true;
        }
        $pending = 0;
        foreach ($suspects as $relative => $hash) {
            $verdict = $results[$hash]['verdict'] ?? '';
            if ($verdict === 'malicious') {
                $this->found($job, 'threats', 'hash:' . $relative . ':' . $hash, 'critical', (string) __('Known malware file'), (string) __('guard25 cloud knows this exact file as malware (%1 antivirus engines). Delete it, change all passwords and find out how it got there.', max(1, (int) $results[$hash]['malicious'])), (string) $relative, 'file');
            } elseif ($verdict === 'pending') {
                $pending++;
            }
        }
        if ($pending > 0) {
            $job['coverage'][] = (string) __('guard25 cloud is still analysing %1 suspicious file(s); the next scan asks again.', $pending);
        }

        return true;
    }

    /**
     * @param array<string, mixed> $job
     */
    private function stepPasswords(array &$job, float $deadline): bool
    {
        $result = $this->passwords->runFrom((int) ($job['cursor'] ?? 0), $deadline);
        foreach ($result['found'] as $user) {
            $this->found(
                $job,
                'passwords',
                'weak:' . $user['id'],
                'critical',
                (string) __('Guessable password on the administrator %1', $user['username']),
                $user['reason'] === 'common'
                    ? (string) __('Its password is one of the passwords attackers try first. Change it now to a long, unique password.')
                    : (string) __('Its password is based on the username, the person\'s name or the shop name. Change it now to a long, unique password.'),
                $user['username'],
                'user'
            );
        }
        $job['cursor'] = $result['last'];

        return $result['done'];
    }

    /**
     * @param array<string, mixed> $job
     */
    private function stepVulnerabilities(array &$job): bool
    {
        $state = $this->vulnerabilities->state();
        if ($state['checked_at'] < time() - ($job['trigger'] === 'schedule' ? 6 * 3600 : 300)) {
            $error = $this->vulnerabilities->check();
            if ($error !== null) {
                $job['coverage'][] = (string) __('Known vulnerabilities were not checked: %1', $error);
                // Keep the findings of the last check: nothing is known to be fixed.
                $job['checks'][] = 'vulnerabilities_failed';
            }
            $state = $this->vulnerabilities->state();
        }
        foreach ($state['affected'] as $item) {
            $fixed = $item['fixed_in'] !== ''
                ? (string) __('Fixed in version %1: update the package (composer update %2) and deploy.', $item['fixed_in'], $item['package'])
                : (string) __('No fixed version yet: check the advisory for a workaround, or remove the package until there is a fix.');
            $this->found(
                $job,
                'vulnerabilities',
                $item['key'] . ':' . $item['version'],
                $item['severity'] === 'unknown' ? 'high' : $item['severity'],
                (string) __('%1 %2: %3', $item['package'], $item['version'], $item['title']),
                trim($fixed . ($item['cve'] !== '' ? ' ' . $item['cve'] . '.' : '') . ($item['link'] !== '' ? ' ' . $item['link'] : '')),
                $item['package'],
                'package'
            );
        }
        if ($state['dev_packages'] > 0) {
            $job['coverage'][] = (string) __('%1 development packages (require-dev) are installed and were not checked for known vulnerabilities. A live shop should be installed with composer install --no-dev.', $state['dev_packages']);
        }
        if ($state['unversioned'] !== []) {
            $job['coverage'][] = (string) __('Modules in app/code have no Composer version and were not checked for known vulnerabilities: %1.', implode(', ', array_slice($state['unversioned'], 0, 20)));
        }

        return true;
    }

    /**
     * A check that stopped at its row limit keeps its open findings: they may be among the rows it did not read.
     *
     * @param array<string, mixed> $job
     */
    private function noteCapped(array &$job, string $check): bool
    {
        if ($this->siteChecks->wasCapped($check)) {
            $job['capped'] = array_values(array_unique([...(array) ($job['capped'] ?? []), $check]));
            $job['coverage'][] = $check === 'content'
                ? (string) __('More than %1 matches in one place; only the first %1 were checked, and earlier findings stay open.', SiteChecks::CONTENT_LIMIT)
                : (string) __('There are more administrators or integrations than one scan checks; earlier findings stay open.');
        }

        return true;
    }

    /**
     * Closes findings that are gone, stores the summary and tells the shop.
     *
     * @param array<string, mixed> $job
     */
    private function stepFinish(array &$job): bool
    {
        $root = $this->root();
        foreach ($this->findings->query(Findings::OPEN, 5000) as $finding) {
            if ($finding['item_type'] === 'file' && $finding['item'] !== '' && $finding['check_id'] !== 'server' && !file_exists($root . $finding['item'])) {
                $this->findings->fix((int) $finding['finding_id']);
            }
        }
        $checks = (array) $job['checks'];
        $resolvable = array_values(array_diff($checks, ['files', 'threats', 'vulnerabilities_failed'], (array) ($job['capped'] ?? []), (array) ($job['failed'] ?? [])));
        if (in_array('vulnerabilities_failed', $checks, true)) {
            $resolvable = array_values(array_diff($resolvable, ['vulnerabilities']));
        }
        $complete = $job['type'] === 'full' && in_array('files', $checks, true) && $job['files'] < self::MAX_FILES;
        if ($complete && empty($job['cloud_failed'])) {
            // Only when guard25 cloud saw every file: otherwise findings of the files it missed would be closed.
            $resolvable[] = 'malware';
            if (!empty($job['cloud_asked'])) {
                $this->state->set(self::HISTORY_KEY, ['scan' => (string) $job['scan_ref'], 'packages' => (string) $job['packages']]);
            }
        }
        $this->findings->resolveUnseen((int) $job['id'], $resolvable);

        if ($job['type'] === 'full' && in_array('files', $checks, true) && $job['files'] < self::MAX_FILES) {
            $this->resource->getConnection()->delete($this->table(), ['scan_id <> ?' => (int) $job['id']]);
        }
        if ((int) $job['vendor_changes'] > 0) {
            $job['coverage'][] = (string) __('%1 files in vendor/ changed together with the installed Composer packages; they are not listed one by one.', (int) $job['vendor_changes']);
        }

        $coverage = array_values(array_unique((array) $job['coverage']));
        if ($this->cloud->has('malware_scan')) {
            $coverage[] = (string) __('Magento\'s own files are compared with the official release, every file that can carry code is checked against malware signatures, and after the first complete full scan every new or changed PHP and JavaScript file is listed. All three run on guard25 cloud.');
            $coverage[] = (string) __('Card-skimmer and obfuscation rules skip vendor/, lib/web/ and pub/static/ (packaged code, where payment modules legitimately read card fields); changes there are found by the file comparison.');
            if (!$this->cloud->has('cloud_check')) {
                $coverage[] = (string) __('Suspicious files were not checked against guard25 cloud\'s malware intelligence: your plan does not include the cloud check.');
            }
        } else {
            $coverage[] = (string) __('Files are not scanned for malware: your plan does not include the malware scan.');
        }
        if (!$this->cloud->has('security_scan')) {
            $coverage[] = (string) __('Server setup, public files, admin accounts and injected scripts are not checked: your plan does not include the security scan.');
        }
        if (!$this->cloud->has('vulnerability_alerts')) {
            $coverage[] = (string) __('Installed versions are not checked against known vulnerabilities: your plan does not include vulnerability alerts.');
        }
        $coverage[] = (string) __('Not covered: generated/ and var/ (rebuilt by Magento), files outside the Magento folder, the server\'s own software, and malware that only lives in memory or in the database outside the places listed. Ask your host about server-level scanning.');

        $counts = $this->findings->counts();
        $previous = $this->state->get(self::LAST_KEY);
        $summary = [
            'id' => (int) $job['id'],
            'type' => $job['type'],
            'trigger' => $job['trigger'],
            'started' => (int) $job['started'],
            'finished' => time(),
            'files' => (int) $job['files'],
            'read' => (int) $job['read'],
            'checks' => array_values(array_diff($checks, ['vulnerabilities_failed'])),
            'counts' => $counts,
            'new' => $job['new'],
            'coverage' => $coverage,
            'last_full' => $job['type'] === 'full' ? time() : (int) ($previous['last_full'] ?? 0),
        ];
        $this->state->set(self::LAST_KEY, $summary);

        $worst = EventLog::INFO;
        foreach (array_reverse(Findings::ORDER) as $severity) {
            foreach ($job['new'] as $new) {
                if ($new['severity'] === $severity) {
                    $worst = $severity;
                }
            }
        }
        $label = $job['type'] === 'full' ? __('Full') : __('Quick');
        $message = $job['new'] !== []
            ? (string) __('%1 scan found %2 new problem(s): %3', $label, count($job['new']), implode('; ', array_slice(array_column($job['new'], 'title'), 0, 5)))
            : (string) __('%1 scan finished: %2 files, no new problems, %3 open.', $label, (int) $job['files'], $counts['total']);
        $this->eventLog->log('scan_finished', $worst, $message, [
            'scan' => (int) $job['id'],
            'new' => count($job['new']),
            'critical' => $counts['critical'],
            'high' => $counts['high'],
            'medium' => $counts['medium'],
            'low' => $counts['low'],
        ], $job['trigger'] === 'schedule' ? 'guard25' : null);
        $this->events->dispatch(self::EVENT, ['summary' => $summary]);

        return true;
    }

    private function root(): string
    {
        return rtrim($this->directories->getRoot(), '/') . '/';
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
