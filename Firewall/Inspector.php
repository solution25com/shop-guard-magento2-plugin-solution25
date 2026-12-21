<?php

declare(strict_types=1);

namespace Solution25\Guard25\Firewall;

use Solution25\Guard25\Support\Quiet;

/**
 * Request checks shared by the firewall inside Magento and the firewall before Magento
 * (Firewall/early/guard25-firewall.php repeats these regexes, because no Magento class is loaded there;
 * a unit test keeps both identical).
 */
class Inspector
{
    /**
     * Attacks that are never a legitimate request, checked against the twice-decoded query string.
     */
    public const ATTACKS = [
        'traversal' => '#(?:\.\./|\.\.\\\\){2,}.*(?:etc/passwd|app/etc/env\.php|wp-config|proc/self)#i',
        'wrapper' => '#(?:php://(?:input|filter)|data://text/plain;base64|expect://|phar://)#i',
        'sqli' => '#\bunion(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|\+)+)?select\b|\b(?:sleep|benchmark)\s*\(\s*\d#i',
        'xss' => '#<\s*script\b|javascript\s*:\s*[a-z]|\bon(?:error|load)\s*=#i',
    ];

    /**
     * Customer and API login endpoints (path without the store code or /index.php).
     */
    public const LOGIN_PATHS = '#(?:/v1/integration/(?:customer|admin)/token|/customer/(?:account/loginpost|ajax/login))/?$#i';

    public static function attack(string $queryString): ?string
    {
        $query = rawurldecode(rawurldecode($queryString));
        if ($query === '') {
            return null;
        }
        foreach (self::ATTACKS as $name => $regex) {
            if (preg_match($regex, $query) === 1) {
                return $name;
            }
        }

        return null;
    }

    /**
     * Name of the probe the request matches ("probe_<name>"), or null.
     *
     * @param array{paths: array<string, string>, user_agents: string} $probes
     */
    public static function probe(string $path, string $userAgent, array $probes): ?string
    {
        foreach ($probes['paths'] as $name => $regex) {
            if (Quiet::call(static fn () => preg_match($regex, $path)) === 1) {
                return 'probe_' . $name;
            }
        }
        if ($probes['user_agents'] !== '' && $userAgent !== '' && Quiet::call(static fn () => preg_match($probes['user_agents'], $userAgent)) === 1) {
            return 'probe_scanner';
        }

        return null;
    }

    /**
     * Path of a request URI without the query, /index.php or the domain.
     */
    public static function path(string $uri): string
    {
        $path = (string) parse_url($uri, PHP_URL_PATH);
        $path = '/' . ltrim(rawurldecode($path), '/');

        return (string) preg_replace('#^/index\.php(?=/|$)#i', '', $path) ?: '/';
    }

    /**
     * @return array<string, \Magento\Framework\Phrase>
     */
    public static function reasonLabels(): array
    {
        return [
            'blocked' => __('blocked address'),
            'feed' => __('known attacker (IP reputation list)'),
            'php_upload' => __('PHP file in pub/media or pub/static'),
            'traversal' => __('path traversal'),
            'wrapper' => __('PHP wrapper attack'),
            'sqli' => __('SQL injection'),
            'xss' => __('script injection'),
            'probe_scanner' => __('vulnerability scanner'),
            'probe_secret_files' => __('probe for secret files (.env, .git)'),
            'probe_wordpress' => __('probe for WordPress'),
            'probe_database_tools' => __('probe for database tools'),
            'probe_phpunit_rce' => __('PHPUnit exploit'),
            'probe_webshells' => __('probe for web shells'),
            'probe_php_info' => __('probe for phpinfo files'),
            'probe_backups' => __('probe for backups'),
            'probe_config_files' => __('probe for configuration files'),
            'probe_other_systems' => __('probe for other shop systems'),
            'probe_server_admin' => __('probe for server admin tools'),
        ];
    }
}
