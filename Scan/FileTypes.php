<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

/**
 * File kinds the scan tells apart. It holds no malware signatures: those stay on guard25 cloud (CloudFileScan).
 */
class FileTypes
{
    public const MAX_READ = 5242880;
    public const SMALL_FILE = 65536;
    public const PHP_EXTENSIONS = ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'inc'];
    private const SCRIPT_EXTENSIONS = [
        'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'inc', 'js', 'html', 'htm', 'svg',
        'htaccess', 'ini', 'ico', 'txt', 'sh', 'pl', 'py', 'cgi',
    ];
    /** Code that comes in packages: vendor/, Magento's own lib/web/ and pub/static/, which copies them. */
    private const PACKAGED = ['vendor/', 'lib/web/', 'pub/static/'];

    /**
     * php, js, server_config or other.
     */
    public static function type(string $path): string
    {
        $name = strtolower(basename($path));
        if ($name === '.htaccess' || $name === '.user.ini') {
            return 'server_config';
        }
        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
        if (in_array($ext, self::PHP_EXTENSIONS, true)) {
            return 'php';
        }

        return in_array($ext, ['js', 'html', 'htm', 'svg'], true) ? 'js' : 'other';
    }

    /**
     * Whether guard25 cloud should check a file: small files always, larger ones only when they can carry code.
     */
    public static function worthChecking(string $path, int $size): bool
    {
        if ($size <= 0 || $size > self::MAX_READ) {
            return false;
        }
        if ($size <= self::SMALL_FILE) {
            return true;
        }
        $name = strtolower(basename($path));

        return $name === '.htaccess' || in_array(strtolower(pathinfo($name, PATHINFO_EXTENSION)), self::SCRIPT_EXTENSIONS, true);
    }

    /**
     * Files that hold credentials or customer data: their content never leaves the shop, only their fingerprint
     * (Magento's env.php and config.php, Composer's auth.json, .env files, keys and certificates, database dumps and
     * exports).
     */
    public static function sensitive(string $path): bool
    {
        $name = strtolower(basename($path));

        return in_array(strtolower($path), ['app/etc/env.php', 'app/etc/config.php', 'auth.json'], true)
            || $name === 'auth.json' || $name === '.env' || str_starts_with($name, '.env.')
            || preg_match('/^id_(?:rsa|dsa|ecdsa|ed25519)/', $name) === 1
            || preg_match('/\.(?:pem|key|p12|pfx|jks|kdbx|sql|sql\.gz|sql\.zip|csv|bak|dump)$/', $name) === 1;
    }

    /**
     * Whether a file that is not a script by its name can carry code at all: PHP's opening tag or a script tag.
     */
    public static function mayCarryCode(string $content): bool
    {
        return str_contains($content, '<?') || stripos($content, '<script') !== false;
    }

    public static function packaged(string $path): bool
    {
        foreach (self::PACKAGED as $prefix) {
            if (str_starts_with($path, $prefix)) {
                return true;
            }
        }

        return false;
    }
}
