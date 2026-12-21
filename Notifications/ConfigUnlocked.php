<?php

declare(strict_types=1);

namespace Solution25\Guard25\Notifications;

use Magento\Framework\Notification\MessageInterface;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Solution25\Guard25\ConfigLock\ConfigLock;

/**
 * System message while the configuration lock is unlocked on the server.
 */
class ConfigUnlocked implements MessageInterface
{
    private ?int $until = null;

    public function __construct(private readonly ConfigLock $lock, private readonly TimezoneInterface $timezone)
    {
    }

    private function until(): int
    {
        return $this->until ??= $this->lock->available() ? $this->lock->unlockedUntil() : 0;
    }

    public function getIdentity(): string
    {
        return 'guard25_config_unlocked_' . $this->until();
    }

    public function isDisplayed(): bool
    {
        try {
            return $this->until() > 0;
        } catch (\Throwable) {
            return false;
        }
    }

    public function getText(): string
    {
        return (string) __(
            'guard25 configuration is UNLOCKED until %1: security settings can be changed from the browser. It locks again by itself; lock it now with bin/magento guard25:lock.',
            $this->timezone->formatDateTime(new \DateTime('@' . $this->until()), \IntlDateFormatter::MEDIUM, \IntlDateFormatter::SHORT)
        );
    }

    public function getSeverity(): int
    {
        return self::SEVERITY_MAJOR;
    }
}
