<?php
/**
 * guard25 firewall before Magento. PHP runs this file before every request (auto_prepend_file), so a
 * blocked address costs no Magento boot, no database query and no module.
 *
 * No Magento class is available here. Everything it needs is in the config file guard25 writes to
 * var/guard25/ (blocked addresses, the IP reputation list, the allowlist, how to
 * read the visitor's address, probe rules). With a broken or missing config, an expired license or the
 * emergency switch, it does nothing and Magento runs as usual.
 *
 * Emergency switch: create an empty file named "disabled" in var/guard25/.
 *
 * The attack regexes repeat Solution25\Guard25\Firewall\Inspector::ATTACKS; keep both identical.
 *
 * Coding standard: this file runs before Magento, so Magento's error handler, response object and file
 * classes do not exist yet. It must suppress its own warnings (a warning printed here would break every page),
 * include its config file and answer a blocked request with echo and exit.
 */
// phpcs:disable Generic.PHP.NoSilencedErrors.Discouraged
// phpcs:disable Magento2.Security.IncludeFile.FoundIncludeFile
// phpcs:disable Magento2.Security.LanguageConstruct.DirectOutput
// phpcs:disable Magento2.Security.LanguageConstruct.ExitUsage

if (defined('GUARD25_FIREWALL_LOADED')) {
    return;
}
define('GUARD25_FIREWALL_LOADED', true);

(static function (): void {
    if (PHP_SAPI === 'cli' || !defined('GUARD25_FIREWALL_CONFIG')) {
        return;
    }
    $dir = dirname(GUARD25_FIREWALL_CONFIG);
    if (!is_file(GUARD25_FIREWALL_CONFIG) || file_exists($dir . '/disabled')) {
        return;
    }
    // The pointer names the current config file (a new name per version, so OPcache never serves an old one).
    $name = trim((string) @file_get_contents(GUARD25_FIREWALL_CONFIG));
    if (preg_match('/^firewall-config-\d+-[0-9a-f]{8}\.php$/', $name) !== 1) {
        return;
    }
    try {
        $config = @include $dir . '/' . $name;
    } catch (\Throwable $e) {
        return; // A broken config file must never take the shop down: the firewall inside Magento still runs.
    }
    if (!is_array($config) || empty($config['until']) || (int) $config['until'] < time()) {
        return;
    }
    // From here on this request is checked; the firewall inside Magento then skips its own checks.
    define('GUARD25_FIREWALL_EARLY', true);

    $normalize = static function ($ip): string {
        $ip = trim((string) $ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return '';
        }
        $packed = inet_pton($ip);
        if ($packed === false) {
            return '';
        }
        if (strlen($packed) === 16 && strpos($packed, str_repeat("\0", 10) . "\xff\xff") === 0) {
            $packed = substr($packed, 12);
        }
        $out = inet_ntop($packed);

        return $out === false ? '' : $out;
    };

    $inRange = static function (string $ip, string $range) use ($normalize): bool {
        if (strpos($range, '/') === false) {
            return $normalize($range) === $ip;
        }
        [$subnet, $bits] = explode('/', $range, 2);
        $ipBin = inet_pton($ip);
        $subnetBin = inet_pton($normalize($subnet));
        if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }
        $bits = (int) $bits;
        $bytes = intdiv($bits, 8);
        $remainder = $bits % 8;
        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subnetBin, 0, $bytes)) {
            return false;
        }
        if ($remainder > 0) {
            $mask = (0xFF << (8 - $remainder)) & 0xFF;

            return (ord($ipBin[$bytes]) & $mask) === (ord($subnetBin[$bytes]) & $mask);
        }

        return true;
    };

    $inRanges = static function (string $ip, $ranges) use ($inRange): bool {
        foreach ((array) $ranges as $range) {
            if ($inRange($ip, (string) $range)) {
                return true;
            }
        }

        return false;
    };

    // The visitor's address, read exactly like guard25 does inside Magento.
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $normalize($_SERVER['REMOTE_ADDR']) : '';
    $source = isset($config['ip_source']) ? (string) $config['ip_source'] : 'REMOTE_ADDR';
    $trusted = isset($config['trusted_proxies']) && is_array($config['trusted_proxies']) ? $config['trusted_proxies'] : [];
    if ($source !== 'REMOTE_ADDR' && !empty($_SERVER[$source]) && ($trusted === [] || $inRanges($ip, $trusted))) {
        $raw = (string) $_SERVER[$source];
        $candidates = array_map('trim', explode(',', strlen($raw) > 2000 ? substr($raw, -2000) : $raw));
        if ($source === 'HTTP_X_FORWARDED_FOR') {
            foreach (array_reverse($candidates) as $candidate) {
                $candidate = $normalize($candidate);
                if ($candidate === '' || $inRanges($candidate, $trusted)) {
                    continue;
                }
                $ip = $candidate;
                break;
            }
        } else {
            $candidate = $normalize($candidates[0]);
            if ($candidate !== '') {
                $ip = $candidate;
            }
        }
    }
    if ($ip === '' || $inRanges($ip, $config['allowlist'] ?? [])) {
        return;
    }

    $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/';
    $path = '/' . ltrim(rawurldecode((string) parse_url($uri, PHP_URL_PATH)), '/');
    $path = (string) preg_replace('#^/index\.php(?=/|$)#i', '', $path);
    $path = $path === '' ? '/' : $path;
    $script = isset($_SERVER['SCRIPT_FILENAME']) ? str_replace('\\', '/', (string) $_SERVER['SCRIPT_FILENAME']) : '';
    $post = isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST';
    $agent = isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : '';

    // Logins: the admin, customer and API token logins, and the GraphQL customer token.
    $login = (!empty($config['admin_path']) && @preg_match((string) $config['admin_path'], $path) === 1)
        || preg_match('#(?:/v1/integration/(?:customer|admin)/token|/customer/(?:account/loginpost|ajax/login))/?$#i', $path) === 1;
    if (!$login && $post && preg_match('#/graphql/?$#i', $path) === 1 && (int) ($_SERVER['CONTENT_LENGTH'] ?? 0) <= 65536) {
        $body = (string) @file_get_contents('php://input', false, null, 0, 65536);
        $login = stripos($body, 'generateCustomerToken') !== false;
    }

    $deny = static function (string $reason, string $message) use ($ip, $uri, $dir, $agent, $path): void {
        $log = $dir . '/firewall-log.php';
        if (!file_exists($log) || filesize($log) < 1048576) {
            $line = json_encode([
                't' => time(),
                'ip' => $ip,
                'r' => $reason,
                'u' => substr($uri, 0, 200),
                'a' => substr($agent, 0, 150),
            ]);
            if (!file_exists($log)) {
                @file_put_contents($log, "<?php exit; ?>\n", LOCK_EX);
            }
            @file_put_contents($log, $line . "\n", FILE_APPEND | LOCK_EX);
        }
        $api = preg_match('#^/(?:rest|soap|graphql)(?:/|$)#i', $path) === 1;
        if (!headers_sent()) {
            http_response_code(403);
            header($api ? 'Content-Type: application/json' : 'Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('X-Robots-Tag: noindex');
        }
        if ($api) {
            echo json_encode(['message' => $message], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            exit;
        }
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1"><title>403 – Access denied</title>'
            . '<style>body{font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#1d2327;'
            . 'background:#f6f7f7;margin:0;padding:10vh 20px}main{max-width:560px;margin:0 auto;background:#fff;'
            . 'border:1px solid #c3c4c7;border-radius:6px;padding:28px 32px}h1{font-size:22px;margin:0 0 12px}'
            . 'small{color:#646970}</style></head><body><main><h1>403 – Access denied</h1><p>'
            . htmlspecialchars($message, ENT_QUOTES, 'UTF-8') . '</p><p><small>guard25 firewall · '
            . htmlspecialchars($ip, ENT_QUOTES, 'UTF-8') . '</small></p></main></body></html>';
        exit;
    };

    // Addresses blocked on this shop.
    if (isset($config['blocked'][$ip])) {
        $until = (int) $config['blocked'][$ip];
        if (($until === 0 || $until > time()) && ((($config['scope'] ?? '') === 'site') || $login)) {
            $deny('blocked', 'ACCESS DENIED. Your IP address ' . $ip . ' has been blocked after repeated failed login attempts. This incident has been logged.');
        }
    }

    // Known attackers from guard25 cloud are kept away from the logins. Never private or reserved
    // addresses (guard25 also leaves administrators' own addresses out when it writes the config).
    $listed = static function (string $ip) use ($config, $inRanges): bool {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false
            || $inRanges($ip, ['100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15', 'fc00::/7', 'fe80::/10'])) {
            return false;
        }

        return isset($config['feed'][$ip]) || (!empty($config['feed_nets']) && $inRanges($ip, $config['feed_nets']));
    };
    if ($login && $listed($ip)) {
        $deny('feed', 'ACCESS DENIED. Your IP address ' . $ip . ' is on guard25\'s list of addresses that attack online shops, so it cannot log in here. If you are a customer, contact the shop.');
    }

    if (empty($config['rules'])) {
        return;
    }

    // PHP files in pub/media and pub/static never run.
    foreach ((array) ($config['no_php'] ?? []) as $folder) {
        if ($script !== '' && $folder !== '' && strpos($script, (string) $folder) === 0) {
            $deny('php_upload', 'ACCESS DENIED. Running PHP files from this folder is not allowed on this shop.');
        }
    }

    // Probes for files and tools that do not exist in a Magento shop, and vulnerability scanners.
    foreach ((array) ($config['probes']['paths'] ?? []) as $name => $regex) {
        if (@preg_match((string) $regex, $path) === 1) {
            $deny('probe_' . $name, 'ACCESS DENIED. This request looks like an attack and was stopped by the guard25 firewall.');
        }
    }
    $agents = (string) ($config['probes']['user_agents'] ?? '');
    if ($agents !== '' && $agent !== '' && @preg_match($agents, $agent) === 1) {
        $deny('probe_scanner', 'ACCESS DENIED. This request looks like an attack and was stopped by the guard25 firewall.');
    }

    // A few attacks that are never a legitimate request.
    $query = rawurldecode(rawurldecode(isset($_SERVER['QUERY_STRING']) ? (string) $_SERVER['QUERY_STRING'] : ''));
    $rules = [
        'traversal' => '#(?:\.\./|\.\.\\\\){2,}.*(?:etc/passwd|app/etc/env\.php|wp-config|proc/self)#i',
        'wrapper' => '#(?:php://(?:input|filter)|data://text/plain;base64|expect://|phar://)#i',
        'sqli' => '#\bunion(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|\+)+)?select\b|\b(?:sleep|benchmark)\s*\(\s*\d#i',
        'xss' => '#<\s*script\b|javascript\s*:\s*[a-z]|\bon(?:error|load)\s*=#i',
    ];
    foreach ($rules as $name => $regex) {
        if ($query !== '' && preg_match($regex, $query) === 1) {
            $deny($name, 'ACCESS DENIED. This request looks like an attack and was stopped by the guard25 firewall.');
        }
    }
})();
