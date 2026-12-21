<?php

declare(strict_types=1);

namespace Solution25\Guard25\IpBlocking;

use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ReinitableConfigInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Event\ManagerInterface as EventManager;
use Magento\Framework\Phrase;
use Solution25\Guard25\Cron\LogRetention;

/**
 * guard25 settings (core_config_data, default scope), with the WooCommerce defaults and choices.
 */
class Settings
{
    public const DEFAULTS = [
        'login/enabled' => 1,
        'login/max_attempts' => 3,
        'login/window' => 15,
        'login/duration' => 60,
        'login/scope' => 'site',
        'ip/allowlist' => '',
        'ip/source' => 'REMOTE_ADDR',
        'ip/trusted_proxies' => '',
        'log/retention_days' => LogRetention::DEFAULT_DAYS,
        'passwords/leaked' => 1,
        'passwords/customers' => 1,
        'scan/auto' => 1,
        'log/offsite' => 1,
        'alerts/enabled' => 1,
        'alerts/recipients' => '',
        'alerts/min_severity' => 'high',
        'alerts/cooldown' => 60,
        'alerts/digest' => 1,
        'alerts/users' => 1,
    ];

    /** Settings that switch a protection off when they go from 1 to 0. */
    public const PROTECTION_SWITCHES = ['login/enabled', 'passwords/leaked', 'passwords/customers', 'scan/auto', 'log/offsite', 'alerts/enabled'];

    /** @var array<string, mixed> */
    private array $cache = [];

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly WriterInterface $writer,
        private readonly ReinitableConfigInterface $reinitableConfig,
        private readonly TypeListInterface $cacheTypes,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly EventManager $eventManager
    ) {
    }

    public function get(string $key): mixed
    {
        if (!array_key_exists($key, self::DEFAULTS)) {
            return null;
        }
        if (!array_key_exists($key, $this->cache)) {
            $value = $this->scopeConfig->getValue('guard25/' . $key);
            $this->cache[$key] = $value === null ? self::DEFAULTS[$key] : $value;
        }

        return $this->cache[$key];
    }

    /**
     * IP blocking is switched off in the settings, or with the emergency switch in app/etc/env.php:
     * 'guard25' => ['disable_ip_blocking' => true].
     */
    public function blockingEnabled(): bool
    {
        if ($this->emergencyOff()) {
            return false;
        }

        return (int) $this->get('login/enabled') === 1;
    }

    public function emergencyOff(): bool
    {
        try {
            return (bool) $this->deploymentConfig->get('guard25/disable_ip_blocking');
        } catch (\Throwable) {
            return false;
        }
    }

    public function maxAttempts(): int
    {
        return min(50, max(1, (int) $this->get('login/max_attempts')));
    }

    public function windowMinutes(): int
    {
        $window = (int) $this->get('login/window');

        return array_key_exists($window, self::windowChoices()) ? $window : 15;
    }

    public function durationMinutes(): int
    {
        $duration = (int) $this->get('login/duration');

        return array_key_exists($duration, self::durationChoices()) ? $duration : 60;
    }

    public function scope(): string
    {
        return $this->get('login/scope') === 'login' ? 'login' : 'site';
    }

    public function ipSource(): string
    {
        $source = (string) $this->get('ip/source');

        return array_key_exists($source, self::sourceChoices()) ? $source : 'REMOTE_ADDR';
    }

    /**
     * @return list<string>
     */
    public function allowlist(): array
    {
        return IpRange::parseList((string) $this->get('ip/allowlist'))['valid'];
    }

    /**
     * @return list<string>
     */
    public function trustedProxies(): array
    {
        return IpRange::parseList((string) $this->get('ip/trusted_proxies'))['valid'];
    }

    /**
     * Leaked password protection (needs the leaked_passwords feature as well).
     */
    public function scanAutomatically(): bool
    {
        return (bool) (int) $this->get('scan/auto');
    }

    public function leakedPasswords(): bool
    {
        return (bool) (int) $this->get('passwords/leaked');
    }

    /**
     * Whether customer passwords are checked too (administrators always are).
     */
    public function leakedCustomerPasswords(): bool
    {
        return $this->leakedPasswords() && (bool) (int) $this->get('passwords/customers');
    }

    public function retentionDays(): int
    {
        return LogRetention::days($this->get('log/retention_days'));
    }

    /**
     * @param array<string, scalar> $values Validated values by key.
     */
    public function save(array $values): void
    {
        foreach ($values as $key => $value) {
            if (array_key_exists($key, self::DEFAULTS)) {
                $this->writer->save('guard25/' . $key, (string) $value);
            }
        }
        $this->cache = [];
        $this->cacheTypes->cleanType('config');
        $this->reinitableConfig->reinit();
        $this->eventManager->dispatch('guard25_ip_blocks_changed');
    }

    /**
     * @return array<string, Phrase>
     */
    public static function severityChoices(): array
    {
        return ['medium' => __('Medium and above'), 'high' => __('High and critical'), 'critical' => __('Critical only')];
    }

    /**
     * @return array<int, Phrase>
     */
    public static function cooldownChoices(): array
    {
        return [15 => __('15 minutes'), 60 => __('1 hour'), 240 => __('4 hours'), 1440 => __('24 hours')];
    }

    /**
     * @return array<int, Phrase>
     */
    public static function windowChoices(): array
    {
        return [5 => __('5 minutes'), 15 => __('15 minutes'), 30 => __('30 minutes'), 60 => __('1 hour'), 240 => __('4 hours'), 1440 => __('24 hours')];
    }

    /**
     * Block durations in minutes; 0 is permanent.
     *
     * @return array<int, Phrase>
     */
    public static function durationChoices(): array
    {
        return [
            5 => __('5 minutes'), 15 => __('15 minutes'), 30 => __('30 minutes'), 60 => __('1 hour'), 240 => __('4 hours'),
            1440 => __('24 hours'), 10080 => __('7 days'), 43200 => __('30 days'), 0 => __('Permanently'),
        ];
    }

    /**
     * @return array<string, Phrase>
     */
    public static function scopeChoices(): array
    {
        return [
            'site' => __('The entire shop, storefront and admin'),
            'login' => __('Login only (admin login, customer login, REST and GraphQL tokens)'),
        ];
    }

    /**
     * @return array<string, Phrase>
     */
    public static function sourceChoices(): array
    {
        return [
            'REMOTE_ADDR' => __('Direct connection (REMOTE_ADDR) – recommended'),
            'HTTP_X_FORWARDED_FOR' => __('X-Forwarded-For header (behind a proxy, load balancer or Varnish)'),
            'HTTP_CF_CONNECTING_IP' => __('CF-Connecting-IP header (behind Cloudflare)'),
            'HTTP_X_REAL_IP' => __('X-Real-IP header (behind an nginx proxy)'),
            'HTTP_FASTLY_CLIENT_IP' => __('Fastly-Client-IP header (Adobe Commerce Cloud, Fastly)'),
        ];
    }
}
