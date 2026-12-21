<?php

declare(strict_types=1);

namespace Solution25\Guard25\ConfigLock;

use Magento\Framework\Encryption\EncryptorInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\InstallationId;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Configuration lock: while it is on, guard25's settings, its license, the firewall switch, the removal of
 * two-factor login and the security-related Magento settings cannot be changed from the browser, not even by an
 * administrator. It is unlocked for a while only on the server (bin/magento guard25:unlock --minutes=30), so a
 * stolen admin session cannot switch the protection off. The command line itself is never locked.
 *
 * The unlock time is signed with the shop's encryption key: writing a later time into the database does not unlock.
 */
class ConfigLock
{
    public const STATE_KEY = 'config_lock';
    public const MAX_MINUTES = 1440;
    /** Magento settings the lock protects (path prefixes). */
    public const LOCKED_PATHS = [
        'guard25/', 'admin/security/', 'admin/captcha/', 'admin/url/', 'twofactorauth/', 'recaptcha_backend/',
        'web/secure/', 'web/unsecure/', 'web/cookie/', 'dev/',
    ];

    private ?bool $cli = null;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly StateStore $store,
        private readonly EncryptorInterface $encryptor,
        private readonly InstallationId $installation,
        private readonly EventLog $eventLog
    ) {
    }

    public function available(): bool
    {
        return $this->cloud->has('config_lock');
    }

    public function isLocked(): bool
    {
        return $this->available() && $this->unlockedUntil() === 0;
    }

    /**
     * Whether the lock stops this request: locked, and not the command line.
     */
    public function applies(): bool
    {
        return !$this->isCli() && $this->isLocked();
    }

    /**
     * End of the server unlock, or 0 when locked.
     */
    public function unlockedUntil(): int
    {
        $state = $this->store->get(self::STATE_KEY);
        $until = (int) ($state['until'] ?? 0);
        if ($until <= time() || !is_string($state['sig'] ?? null) || !hash_equals($this->sign($until), $state['sig'])) {
            return 0;
        }

        return $until;
    }

    /**
     * Unlocks for some minutes (command line only). Returns the end of the unlock.
     */
    public function unlockFromServer(int $minutes): int
    {
        if (!$this->isCli()) {
            throw new \RuntimeException('The configuration lock is only unlocked on the server, with bin/magento guard25:unlock.');
        }
        $minutes = min(self::MAX_MINUTES, max(1, $minutes));
        $until = time() + $minutes * 60;
        $this->store->set(self::STATE_KEY, ['until' => $until, 'sig' => $this->sign($until)]);
        $this->eventLog->log(
            'lock_changed',
            EventLog::HIGH,
            (string) __('Configuration unlocked on the server for %1 minutes.', $minutes),
            ['action' => 'unlock', 'minutes' => $minutes, 'until' => gmdate('Y-m-d H:i:s', $until)]
        );

        return $until;
    }

    public function lockFromServer(): void
    {
        $this->store->delete(self::STATE_KEY);
        $this->eventLog->log('lock_changed', EventLog::MEDIUM, (string) __('Configuration locked on the server.'), ['action' => 'lock']);
    }

    /**
     * Whether a Magento setting is protected by the lock.
     */
    public static function protects(string $path): bool
    {
        foreach (self::LOCKED_PATHS as $prefix) {
            if (str_starts_with($path, $prefix)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Logs a refused change (critical: someone with admin access tried to weaken the protection).
     *
     * @param array<string, scalar|null> $context
     */
    public function refused(string $what, array $context = []): void
    {
        $this->eventLog->log(
            'lock_blocked',
            EventLog::CRITICAL,
            (string) __('Refused while the configuration is locked: %1.', $what),
            $context + ['result' => 'refused']
        );
    }

    /**
     * Refuses the request's change when the lock applies. Returns true when refused (and logged).
     */
    public function refuse(string $what, array $context = []): bool
    {
        if (!$this->applies()) {
            return false;
        }
        $this->refused($what, $context);

        return true;
    }

    public static function message(): string
    {
        return (string) __('LOCKED. guard25\'s configuration lock is on: security settings and guard25 itself cannot be changed from the browser, not even by an administrator. Unlock on the server with: bin/magento guard25:unlock --minutes=30');
    }

    private function sign(int $until): string
    {
        return $this->encryptor->hash('guard25-unlock|' . $until . '|' . $this->installation->baseUrl());
    }

    private function isCli(): bool
    {
        return $this->cli ??= PHP_SAPI === 'cli';
    }
}
