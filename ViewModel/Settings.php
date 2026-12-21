<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Solution25\Guard25\Cloud\CheckInFields;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\OffsiteLog;
use Solution25\Guard25\ConfigLock\ConfigLock;
use Solution25\Guard25\IpBlocking\ClientIp;
use Solution25\Guard25\Notifications\Alerts;
use Solution25\Guard25\IpBlocking\Settings as Store;

/**
 * guard25 → Settings: login protection, IP addresses and activity log.
 */
class Settings implements ArgumentInterface
{
    public function __construct(
        private readonly Store $store,
        private readonly ClientIp $clientIp,
        private readonly UrlInterface $url,
        private readonly Cloud $cloud,
        private readonly ConfigLock $lock,
        private readonly CheckInFields $checkInFields,
        private readonly Alerts $alerts,
        private readonly OffsiteLog $offsiteLog,
        private readonly TimezoneInterface $timezone
    ) {
    }

    public function has(string $feature): bool
    {
        return $this->cloud->has($feature);
    }

    /**
     * Whether the configuration lock makes this page read-only.
     */
    public function locked(): bool
    {
        return $this->lock->isLocked();
    }

    public function lockMessage(): string
    {
        return ConfigLock::message();
    }

    /**
     * End of the server unlock as local time, or '' when not unlocked.
     */
    public function unlockedUntil(): string
    {
        $until = $this->lock->available() ? $this->lock->unlockedUntil() : 0;

        return $until > 0 ? $this->localTime($until) : '';
    }

    /**
     * Where alerts go when no recipient is set: the shop's general contact address.
     *
     * @return list<string>
     */
    public function alertRecipients(): array
    {
        return $this->checkInFields->alertRecipients();
    }

    /**
     * @return array{waiting: int, failed: int, sent_week: int, last_sent: string|null}
     */
    public function outbox(): array
    {
        return $this->alerts->outbox();
    }

    /**
     * Whether the plan keeps the activity history on guard25 cloud.
     */
    public function offsiteAllowed(): bool
    {
        return $this->offsiteLog->allowed();
    }

    /**
     * @return array{uploaded: string, pending: int}
     */
    public function offsite(): array
    {
        $state = $this->offsiteLog->state();

        return ['uploaded' => $state['uploaded'] > 0 ? $this->localTime($state['uploaded']) : '', 'pending' => $this->offsiteLog->pending()];
    }

    public function localTime(int $timestamp): string
    {
        return $this->timezone->formatDateTime((new \DateTime('@' . $timestamp)), \IntlDateFormatter::MEDIUM, \IntlDateFormatter::SHORT);
    }

    public function value(string $key): string
    {
        return (string) $this->store->get($key);
    }

    public function enabled(): bool
    {
        return (int) $this->store->get('login/enabled') === 1;
    }

    public function emergencyOff(): bool
    {
        return $this->store->emergencyOff();
    }

    public function maxAttempts(): int
    {
        return $this->store->maxAttempts();
    }

    public function window(): int
    {
        return $this->store->windowMinutes();
    }

    public function duration(): int
    {
        return $this->store->durationMinutes();
    }

    public function scope(): string
    {
        return $this->store->scope();
    }

    public function source(): string
    {
        return $this->store->ipSource();
    }

    public function retentionDays(): int
    {
        return $this->store->retentionDays();
    }

    /**
     * @return array<int|string, string>
     */
    public function choices(string $name): array
    {
        $choices = match ($name) {
            'window' => Store::windowChoices(),
            'duration' => Store::durationChoices(),
            'scope' => Store::scopeChoices(),
            'source' => Store::sourceChoices(),
            'min_severity' => Store::severityChoices(),
            'cooldown' => Store::cooldownChoices(),
            default => [],
        };

        return array_map('strval', $choices);
    }

    public function myIp(): string
    {
        return $this->clientIp->get();
    }

    public function saveUrl(): string
    {
        return $this->url->getUrl('guard25/settings/save');
    }
}
