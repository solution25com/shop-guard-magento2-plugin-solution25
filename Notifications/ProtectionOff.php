<?php

declare(strict_types=1);

namespace Solution25\Guard25\Notifications;

use Magento\Framework\Notification\MessageInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Firewall\EarlyFirewall;
use Solution25\Guard25\IpBlocking\Settings;
use Solution25\Guard25\TwoFactor\Status as TwoFactorStatus;

/**
 * Red system message on every admin page while a guard25 protection is switched off, so nobody forgets
 * (or misses that someone else) switched it off.
 */
class ProtectionOff implements MessageInterface
{
    /** @var list<string>|null */
    private ?array $off = null;

    public function __construct(
        private readonly Settings $settings,
        private readonly Cloud $cloud,
        private readonly TwoFactorStatus $twoFactor,
        private readonly EarlyFirewall $firewall
    ) {
    }

    /**
     * Names of the protections that are switched off.
     *
     * @return list<string>
     */
    public function off(): array
    {
        if ($this->off !== null) {
            return $this->off;
        }
        $off = [];
        if ($this->settings->emergencyOff()) {
            $off[] = (string) __('IP blocking (switched off in app/etc/env.php)');
        } elseif ((int) $this->settings->get('login/enabled') !== 1) {
            $off[] = (string) __('IP blocking');
        }
        if (!$this->twoFactor->moduleEnabled()) {
            $off[] = (string) __('two-factor login (Magento_TwoFactorAuth is disabled)');
        }
        if ($this->cloud->has('leaked_passwords') && (int) $this->settings->get('passwords/leaked') !== 1) {
            $off[] = (string) __('leaked password check');
        }
        if (($this->cloud->has('malware_scan') || $this->cloud->has('security_scan')) && (int) $this->settings->get('scan/auto') !== 1) {
            $off[] = (string) __('automatic scans');
        }
        if (($this->cloud->has('offsite_log') || $this->cloud->has('activity_log')) && (int) $this->settings->get('log/offsite') !== 1) {
            $off[] = (string) __('off-site activity log');
        }
        if ($this->cloud->has('firewall') && $this->firewall->isEnabled() && $this->firewall->isSwitchedOff()) {
            $off[] = (string) __('firewall before Magento (emergency switch var/guard25/disabled)');
        }

        return $this->off = $off;
    }

    public function getIdentity(): string
    {
        return 'guard25_protection_off_' . substr(hash('sha256', implode('|', $this->off())), 0, 32);
    }

    public function isDisplayed(): bool
    {
        try {
            return $this->off() !== [];
        } catch (\Throwable) {
            return false;
        }
    }

    public function getText(): string
    {
        return (string) __('guard25 PROTECTION IS OFF: %1. Switch it back on (guard25 → Settings, or on the server for what is switched off there), or find out who switched it off in guard25 → Activity Log.', implode(', ', $this->off()));
    }

    public function getSeverity(): int
    {
        return self::SEVERITY_CRITICAL;
    }
}
