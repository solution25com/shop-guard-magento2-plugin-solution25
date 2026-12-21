<?php

declare(strict_types=1);

namespace Solution25\Guard25\Firewall;

use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\ResourceConnection;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Rules;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\IpRange;
use Solution25\Guard25\IpBlocking\Settings;

/**
 * Firewall before Magento: PHP runs Firewall/early/guard25-firewall.php before every request
 * (auto_prepend_file in pub/.user.ini for PHP-FPM, or in .htaccess for Apache with mod_php).
 *
 * Files: the loader guard25-waf.php in the Magento root (stable, because a missing prepend file breaks
 * every request), the config, the log and the emergency switch in var/guard25/.
 */
class EarlyFirewall
{
    public const STATE_KEY = 'firewall';
    public const LOADER = 'guard25-waf.php';
    public const BEGIN = '; BEGIN guard25 firewall';
    public const END = '; END guard25 firewall';
    public const HT_BEGIN = '# BEGIN guard25 firewall';
    public const HT_END = '# END guard25 firewall';
    public const METHODS = ['user_ini', 'htaccess'];
    private const MAX_BLOCKED = 50000;
    private const OFF_LOADER = "<?php\n// guard25 firewall is switched off. guard25 deletes this file within 15 minutes.\n";

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Settings $settings,
        private readonly Rules $rules,
        private readonly IpReputation $reputation,
        private readonly StateStore $store,
        private readonly ResourceConnection $resource,
        private readonly DirectoryList $directories,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly EventLog $eventLog,
        private readonly Blocker $blocker
    ) {
    }

    public function isEnabled(): bool
    {
        return !empty($this->store->get(self::STATE_KEY)['enabled']);
    }

    /**
     * Whether the firewall ran before Magento in this request.
     */
    public static function isActive(): bool
    {
        return defined('GUARD25_FIREWALL_EARLY') && GUARD25_FIREWALL_EARLY;
    }

    public function isSwitchedOff(): bool
    {
        return file_exists($this->dataDir() . '/disabled');
    }

    /**
     * How the server runs PHP: user_ini, htaccess or unsupported. The command line cannot tell, so it
     * uses the method chosen before.
     */
    public function method(): string
    {
        if (in_array(PHP_SAPI, ['apache2handler', 'litespeed'], true)) {
            return 'htaccess';
        }
        if (in_array(PHP_SAPI, ['fpm-fcgi', 'cgi-fcgi', 'cgi'], true)) {
            return 'user_ini';
        }
        $method = (string) ($this->store->get(self::STATE_KEY)['method'] ?? '');

        return in_array($method, self::METHODS, true) ? $method : 'unsupported';
    }

    /**
     * @return array{state: string, label: string, detail: string}
     */
    public function status(): array
    {
        if (!$this->cloud->has('firewall')) {
            return [
                'state' => 'not_in_plan',
                'label' => (string) __('Not in your plan'),
                'detail' => (string) __('The firewall before Magento is not part of your guard25 plan.'),
            ];
        }
        if ($this->isEnabled() && $this->isSwitchedOff()) {
            return [
                'state' => 'switched_off',
                'label' => (string) __('Switched off on the server'),
                'detail' => (string) __('The emergency switch var/guard25/disabled exists, so the firewall lets every request through. Delete the file to switch it on again.'),
            ];
        }
        if (self::isActive()) {
            return [
                'state' => 'active',
                'label' => (string) __('Active'),
                'detail' => (string) __('Blocked addresses and attacks are stopped before Magento loads.'),
            ];
        }
        $prepend = (string) ini_get('auto_prepend_file');
        if ($prepend !== '' && !str_contains($prepend, 'guard25')) {
            return [
                'state' => 'conflict',
                'label' => (string) __('Another firewall is in the way'),
                'detail' => (string) __('PHP already runs %1 before every request (auto_prepend_file). Only one file can do that. Switch the other firewall\'s early mode off first.', $prepend),
            ];
        }
        if ($this->isEnabled()) {
            return [
                'state' => PHP_SAPI === 'cli' ? 'installed' : 'pending',
                'label' => PHP_SAPI === 'cli' ? (string) __('Installed') : (string) __('Starting'),
                'detail' => $this->method() === 'user_ini'
                    ? (string) __('Installed. PHP reads .user.ini every few minutes, so the firewall starts within 5 minutes. Reload this page then.')
                    : (string) __('Installed, but this request did not run through it yet. Reload this page. If it stays like this, your host does not allow auto_prepend_file in .htaccess.'),
            ];
        }

        return [
            'state' => 'off',
            'label' => (string) __('Off'),
            'detail' => (string) __('Blocked addresses and attacks are stopped inside Magento, after it loaded. Switch the firewall on to stop them earlier.'),
        ];
    }

    /**
     * Switches the firewall on. Returns an error message, or null when it worked.
     */
    public function enable(string $method = '', ?string $actor = null): ?string
    {
        if (!$this->cloud->has('firewall')) {
            return (string) __('The firewall before Magento is not in your plan.');
        }
        $method = in_array($method, self::METHODS, true) ? $method : $this->method();
        if ($method === 'unsupported') {
            return PHP_SAPI === 'cli'
                ? (string) __('The command line cannot tell how the web server runs PHP. Add --method=user_ini (PHP-FPM, nginx) or --method=htaccess (Apache with mod_php).')
                : (string) __('This server runs PHP as "%1", where guard25 cannot install a firewall before Magento. The firewall inside Magento keeps working.', PHP_SAPI);
        }
        $prepend = (string) ini_get('auto_prepend_file');
        if (PHP_SAPI !== 'cli' && $prepend !== '' && !str_contains($prepend, 'guard25')) {
            return (string) __('PHP already runs %1 before every request. Switch that firewall\'s early mode off first.', $prepend);
        }
        $written = $this->writeConfig() && $this->writeLoader() && $this->writeServerConfig($method);
        if (!$written) {
            $this->removeFiles();

            return (string) __('guard25 could not write its files (%1, %2, var/guard25). Check the file permissions, or add the lines shown on the Firewall page to the server configuration.', self::LOADER, $method === 'user_ini' ? 'pub/.user.ini' : 'pub/.htaccess');
        }
        $this->store->set(self::STATE_KEY, ['enabled' => true, 'method' => $method, 'at' => time()]);
        $this->eventLog->log('firewall_changed', EventLog::MEDIUM, (string) __('Firewall before Magento switched on.'), ['result' => $method], $actor);

        return null;
    }

    public function disable(?string $actor = null, bool $log = true): void
    {
        $was = $this->isEnabled();
        $this->removeFiles();
        $this->store->delete(self::STATE_KEY);
        if ($log && $was) {
            $this->eventLog->log('firewall_changed', EventLog::HIGH, (string) __('Firewall before Magento switched off.'), [], $actor);
        }
    }

    /**
     * Keeps the config current and the files in place; switches off without the plan (cron, block changes).
     */
    public function refresh(): void
    {
        if (!$this->isEnabled()) {
            $loader = $this->loaderFile();
            if (is_file($loader) && (string) file_get_contents($loader) === self::OFF_LOADER && filemtime($loader) < time() - self::offLoaderSeconds()) {
                $this->deleteOwnFile($loader);
            }

            return;
        }
        if (!$this->cloud->has('firewall')) {
            $this->disable('guard25');

            return;
        }
        $this->writeConfig();
        $loader = $this->loaderFile();
        if (!is_file($loader) || !str_contains((string) file_get_contents($loader), $this->scriptFile())) {
            $this->writeLoader();
        }
        $method = $this->method();
        if ($method !== 'unsupported' && !$this->serverConfigPresent($method)) {
            $this->writeServerConfig($method);
        }
    }

    /**
     * Removes every firewall file and server setting (also used when the module is removed).
     */
    public function removeFiles(): void
    {
        foreach ($this->serverFiles('user_ini') as $file) {
            self::removeBlock($file, self::BEGIN, self::END);
        }
        foreach ($this->serverFiles('htaccess') as $file) {
            self::removeBlock($file, self::HT_BEGIN, self::HT_END);
        }
        $loader = $this->loaderFile();
        if (is_file($loader) && !is_link($loader) && !$this->writeOffLoader()) {
            $this->deleteOwnFile($loader);
        }
        if (is_file($this->configFile())) {
            $this->deleteOwnFile($this->configFile());
        }
        $this->removeOldConfigs('');
    }

    /**
     * PHP-FPM keeps reading the old .user.ini for user_ini.cache_ttl seconds, and a missing prepend file breaks
     * every request: the loader is replaced in one step by an empty one, which the cron deletes later. Switching off
     * again keeps the empty loader as it is.
     */
    private function writeOffLoader(): bool
    {
        $loader = $this->loaderFile();
        if ((string) file_get_contents($loader) === self::OFF_LOADER) {
            return true;
        }
        $tmp = $loader . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $done = file_put_contents($tmp, self::OFF_LOADER, LOCK_EX) !== false && rename($tmp, $loader);
        if (is_file($tmp)) {
            unlink($tmp);
        }
        if ($done && function_exists('opcache_invalidate')) {
            opcache_invalidate($loader, true);
        }

        return $done;
    }

    private static function offLoaderSeconds(): int
    {
        return max(600, 2 * (int) ini_get('user_ini.cache_ttl'));
    }

    /**
     * The lines a server administrator adds when guard25 cannot write them itself.
     */
    public function manualLines(string $method): string
    {
        return $method === 'htaccess'
            ? "php_value auto_prepend_file '" . str_replace("'", '', $this->loaderFile()) . "'"
            : "auto_prepend_file = '" . str_replace("'", '', $this->loaderFile()) . "'";
    }

    /**
     * Writes the config: blocked addresses, the IP reputation list, probe rules and how to read the visitor's address.
     */
    public function writeConfig(): bool
    {
        $dir = $this->dataDir();
        if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
            return false;
        }
        if (!is_file($dir . '/.htaccess')) {
            file_put_contents($dir . '/.htaccess', "Require all denied\n");
        }
        $blocked = [];
        if ($this->settings->blockingEnabled()) {
            $connection = $this->resource->getConnection();
            $rows = $connection->fetchAll(
                $connection->select()
                    ->from($this->resource->getTableName('guard25_ip'), ['ip', 'blocked_until', 'is_permanent'])
                    ->where('blocked_until > ?', gmdate('Y-m-d H:i:s'))
                    ->limit(self::MAX_BLOCKED)
            );
            foreach ($rows as $row) {
                $blocked[(string) $row['ip']] = (int) $row['is_permanent'] ? 0 : (int) strtotime($row['blocked_until'] . ' UTC');
            }
        }
        $feed = $this->settings->emergencyOff() ? [] : $this->reputation->feed();
        $feedNets = [];
        foreach (array_keys($feed) as $entry) {
            if (str_contains((string) $entry, '/')) {
                $feedNets[] = (string) $entry;
                unset($feed[$entry]);
            }
        }
        $noPhp = [];
        foreach ([DirectoryList::MEDIA, DirectoryList::STATIC_VIEW] as $code) {
            $real = realpath($this->directories->getPath($code));
            if ($real !== false) {
                $noPhp[] = rtrim(str_replace('\\', '/', $real), '/') . '/';
            }
        }
        $config = [
            'v' => 1,
            'until' => (int) $this->cloud->entitlement()['until'],
            'scope' => $this->settings->scope(),
            'ip_source' => $this->settings->ipSource(),
            'trusted_proxies' => array_values($this->settings->trustedProxies()),
            'allowlist' => array_values($this->settings->allowlist()),
            'blocked' => $blocked,
            'feed' => $feed,
            'feed_nets' => $feedNets,
            'rules' => true,
            'no_php' => $noPhp,
            'probes' => $this->rules->probes(),
            'admin_path' => $this->adminPathRegex(),
            'written' => time(),
        ];
        $php = "<?php\n// guard25 firewall config. Written by guard25; changes here are overwritten.\nreturn "
            . var_export($config, true) . ";\n";
        // A new file name for every version: OPcache without timestamp checks never serves an old config.
        // The pointer is plain text, read without OPcache.
        $name = 'firewall-config-' . time() . '-' . bin2hex(random_bytes(4)) . '.php';
        if (file_put_contents($dir . '/' . $name, $php, LOCK_EX) === false) {
            return false;
        }
        $pointer = $this->configFile();
        $tmp = $pointer . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $done = file_put_contents($tmp, $name, LOCK_EX) !== false && rename($tmp, $pointer);
        if (is_file($tmp)) {
            $this->deleteOwnFile($tmp);
        }
        $this->removeOldConfigs($done ? $name : '');
        return $done;
    }

    /**
     * Copies the firewall's blocks into the activity log, one entry per address. Probes also count
     * towards IP blocking, like failed logins.
     *
     * @return int requests imported
     */
    public function importLog(): int
    {
        $log = $this->dataDir() . '/firewall-log.php';
        if (!is_file($log) || filesize($log) < 20) {
            return 0;
        }
        $handle = fopen($log, 'c+');
        if ($handle === false || !flock($handle, LOCK_EX)) {
            return 0;
        }
        $lines = explode("\n", (string) stream_get_contents($handle));
        ftruncate($handle, 0);
        rewind($handle);
        fwrite($handle, "<?php exit; ?>\n");
        flock($handle, LOCK_UN);
        fclose($handle);

        $byIp = [];
        foreach ($lines as $line) {
            $entry = json_decode($line, true);
            $ip = is_array($entry) ? IpRange::normalize((string) ($entry['ip'] ?? '')) : '';
            if ($ip === '') {
                continue;
            }
            $byIp[$ip] ??= ['n' => 0, 'reasons' => [], 'probes' => 0, 'blocked' => 0, 'uri' => '', 'ua' => ''];
            ++$byIp[$ip]['n'];
            $byIp[$ip]['uri'] = (string) ($entry['u'] ?? '');
            $byIp[$ip]['ua'] = (string) ($entry['a'] ?? '');
            $reason = (string) preg_replace('/[^a-z0-9_]/', '', strtolower((string) ($entry['r'] ?? '')));
            $byIp[$ip]['reasons'][$reason] = true;
            if ($reason === 'blocked') {
                ++$byIp[$ip]['blocked'];
            }
            // Probes stopped before Magento still count towards IP blocking; inside Magento they counted at once.
            if (str_starts_with($reason, 'probe_') && empty($entry['c'])) {
                ++$byIp[$ip]['probes'];
            }
        }
        $labels = Inspector::reasonLabels();
        $total = 0;
        foreach ($byIp as $ip => $data) {
            $total += $data['n'];
            $reasons = array_map(static fn ($r) => (string) ($labels[$r] ?? $r), array_keys($data['reasons']));
            $attack = array_diff(array_keys($data['reasons']), ['blocked', 'feed']);
            $this->eventLog->log(
                'firewall_blocked',
                $attack !== [] ? EventLog::HIGH : EventLog::LOW,
                (string) __('Firewall stopped %1 request(s) from %2: %3. Last address: %4', $data['n'], $ip, implode(', ', $reasons), mb_substr(strip_tags($data['uri']), 0, 200)),
                ['target' => $ip, 'count' => $data['n'], 'result' => implode(',', array_keys($data['reasons'])), 'user_agent' => mb_substr($data['ua'], 0, 150)],
                'guard25'
            );
            if ($data['blocked'] > 0) {
                // Requests of a blocked address refused before Magento count as its hits, as inside Magento.
                $this->blocker->addHit($ip, $data['blocked']);
            }
            for ($i = 0; $i < min($data['probes'], $this->settings->maxAttempts()); $i++) {
                $this->blocker->recordFailure('', 'probe', $ip);
            }
        }

        return $total;
    }

    /**
     * Writes one stopped request for the activity log (used by the firewall inside Magento).
     */
    public function logDenial(string $ip, string $reason, string $uri, string $agent, bool $counted = false): void
    {
        $dir = $this->dataDir();
        if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
            return;
        }
        $log = $dir . '/firewall-log.php';
        if (is_file($log) && filesize($log) >= 1048576) {
            return;
        }
        if (!is_file($log)) {
            file_put_contents($log, "<?php exit; ?>\n", LOCK_EX);
        }
        $line = json_encode(['t' => time(), 'ip' => $ip, 'r' => $reason, 'u' => mb_substr($uri, 0, 200), 'a' => mb_substr($agent, 0, 150), 'c' => (int) $counted]);
        file_put_contents($log, $line . "\n", FILE_APPEND | LOCK_EX);
    }

    public function dataDir(): string
    {
        return rtrim($this->directories->getPath(DirectoryList::VAR_DIR), '/') . '/guard25';
    }

    /**
     * The pointer file naming the current config file.
     */
    public function configFile(): string
    {
        return $this->dataDir() . '/firewall-config.current';
    }

    /**
     * Deletes only guard25's own files: the loader in the Magento root and files directly in var/guard25.
     */
    private function deleteOwnFile(string $file): void
    {
        if ($file === $this->loaderFile()) {
            // Delete the loader itself, never what a link in its place points to.
            if (is_link($file) || is_file($file)) {
                unlink($file);
            }

            return;
        }
        $dir = realpath($this->dataDir());
        $real = realpath($file);
        if ($real === false || is_link($file)) {
            return;
        }
        if ($dir !== false && dirname($real) === $dir && !str_contains(basename($real), '..') && is_file($real)) {
            unlink($real);
        }
    }

    /**
     * Keeps the current config and the one before it (a request may still be reading it).
     */
    private function removeOldConfigs(string $current): void
    {
        $files = glob($this->dataDir() . '/firewall-config-*.php') ?: [];
        rsort($files);
        foreach ($files as $index => $file) {
            if (basename($file) !== $current && ($current === '' || $index > 1)) {
                $this->deleteOwnFile($file);
            }
        }
    }

    public function loaderFile(): string
    {
        return rtrim($this->directories->getRoot(), '/') . '/' . self::LOADER;
    }

    public function scriptFile(): string
    {
        return __DIR__ . '/early/guard25-firewall.php';
    }

    /**
     * The files that carry the PHP setting: pub/ (document root pub) and the Magento root (document root
     * is the Magento folder).
     *
     * @return list<string>
     */
    public function serverFiles(string $method): array
    {
        $name = $method === 'htaccess' ? '.htaccess' : '.user.ini';

        return [
            rtrim($this->directories->getPath(DirectoryList::PUB), '/') . '/' . $name,
            rtrim($this->directories->getRoot(), '/') . '/' . $name,
        ];
    }

    private function adminPathRegex(): string
    {
        $frontName = (string) $this->deploymentConfig->get('backend/frontName', 'admin');

        return preg_match('/^[A-Za-z0-9_-]{1,100}$/', $frontName) === 1 ? '#^/' . $frontName . '(?:/|$)#i' : '';
    }

    /**
     * What guard25 writes to its loader: the working loader, and the placeholder while the firewall switches off.
     *
     * @return list<string>
     */
    public function loaderContents(): array
    {
        return [$this->loaderCode(), self::OFF_LOADER];
    }

    private function writeLoader(): bool
    {
        return file_put_contents($this->loaderFile(), $this->loaderCode(), LOCK_EX) !== false;
    }

    private function loaderCode(): string
    {
        $script = $this->scriptFile();

        return "<?php\n"
            . "/*\n * guard25 firewall loader. guard25 created this file to run its firewall before\n"
            . " * Magento loads, and removes it when the firewall is switched off.\n */\n"
            . 'if (is_file(' . var_export($script, true) . ")) {\n"
            . "    define('GUARD25_FIREWALL_CONFIG', " . var_export($this->configFile(), true) . ");\n"
            . '    include_once ' . var_export($script, true) . ";\n"
            . "}\n";
    }

    private function writeServerConfig(string $method): bool
    {
        $done = false;
        foreach ($this->serverFiles($method) as $file) {
            if (!is_dir(dirname($file))) {
                continue;
            }
            if ($method === 'user_ini') {
                $ok = self::addBlock($file, self::BEGIN, self::END, $this->manualLines('user_ini'));
            } else {
                $line = $this->manualLines('htaccess');
                $ok = self::addBlock(
                    $file,
                    self::HT_BEGIN,
                    self::HT_END,
                    "<IfModule mod_php.c>\n{$line}\n</IfModule>\n<IfModule mod_php7.c>\n{$line}\n</IfModule>\n<IfModule lsapi_module>\n{$line}\n</IfModule>",
                    true
                );
            }
            $done = $done || $ok;
        }

        return $done;
    }

    private function serverConfigPresent(string $method): bool
    {
        $file = $this->serverFiles($method)[0];

        return is_file($file) && str_contains((string) file_get_contents($file), $method === 'user_ini' ? self::BEGIN : self::HT_BEGIN);
    }

    /**
     * Adds or replaces the marked block. Appended as "\n" + block, so removing it restores the file exactly.
     */
    private static function addBlock(string $file, string $begin, string $end, string $content, bool $prepend = false): bool
    {
        $existing = is_file($file) ? self::stripBlock((string) file_get_contents($file), $begin, $end) : '';
        $block = $begin . "\n" . $content . "\n" . $end . "\n";

        return file_put_contents($file, $prepend ? $block . $existing : $existing . "\n" . $block, LOCK_EX) !== false;
    }

    private static function removeBlock(string $file, string $begin, string $end): void
    {
        if (!is_file($file)) {
            return;
        }
        $content = (string) file_get_contents($file);
        if (!str_contains($content, $begin)) {
            return;
        }
        file_put_contents($file, self::stripBlock($content, $begin, $end), LOCK_EX);
    }

    public static function stripBlock(string $content, string $begin, string $end): string
    {
        return (string) preg_replace('/\n?' . preg_quote($begin, '/') . '.*?' . preg_quote($end, '/') . "\n/s", '', $content);
    }
}
