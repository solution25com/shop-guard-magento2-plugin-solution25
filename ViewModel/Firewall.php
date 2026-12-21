<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\UrlInterface;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Rules;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Firewall\EarlyFirewall;
use Solution25\Guard25\Firewall\IpReputation;
use Solution25\Guard25\IpBlocking\Blocker;

/**
 * guard25 → Firewall before Magento.
 */
class Firewall implements ArgumentInterface
{
    /** @var array{state: string, label: string, detail: string}|null */
    private ?array $status = null;

    public function __construct(
        private readonly EarlyFirewall $firewall,
        private readonly Rules $rules,
        private readonly IpReputation $reputation,
        private readonly Blocker $blocker,
        private readonly EventLog $eventLog,
        private readonly Cloud $cloud,
        private readonly UrlInterface $url,
        private readonly TimezoneInterface $timezone
    ) {
    }

    /**
     * @return array{state: string, label: string, detail: string}
     */
    public function status(): array
    {
        return $this->status ??= $this->firewall->status();
    }

    public function badge(): string
    {
        return match ($this->status()['state']) {
            'active' => 'ok',
            'pending', 'installed', 'off' => 'medium',
            default => 'high',
        };
    }

    public function has(string $feature): bool
    {
        return $this->cloud->has($feature);
    }

    public function isEnabled(): bool
    {
        return $this->firewall->isEnabled();
    }

    public function canInstall(): bool
    {
        return $this->firewall->method() !== 'unsupported';
    }

    public function method(): string
    {
        $method = $this->firewall->method();

        return $method === 'unsupported' ? 'user_ini' : $method;
    }

    public function manualLines(): string
    {
        return $this->firewall->manualLines($this->method());
    }

    public function serverFile(): string
    {
        return $this->method() === 'htaccess' ? 'pub/.htaccess' : 'pub/.user.ini';
    }

    public function blockedNow(): int
    {
        return $this->blocker->countActive();
    }

    public function reputationEntries(): ?int
    {
        if (!$this->cloud->has('ip_reputation')) {
            return null;
        }

        return count($this->reputation->feed());
    }

    public function reputationSyncedAt(): string
    {
        $at = $this->reputation->state()['synced_at'];

        return $at > 0 ? $this->time(gmdate('Y-m-d H:i:s', $at)) : '';
    }

    public function rulesVersion(): string
    {
        return $this->rules->version();
    }

    public function probeCount(): int
    {
        return count($this->rules->probes()['paths']);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function recent(): array
    {
        return $this->eventLog->query(['event_type' => 'firewall_blocked', 'per_page' => 10])['items'];
    }

    public function time(string $utc): string
    {
        try {
            return $this->timezone->formatDateTime(
                new \DateTimeImmutable($utc, new \DateTimeZone('UTC')),
                \IntlDateFormatter::MEDIUM,
                \IntlDateFormatter::SHORT
            );
        } catch (\Throwable) {
            return $utc;
        }
    }

    public function toggleUrl(): string
    {
        return $this->url->getUrl('guard25/firewall/toggle');
    }

    public function activityUrl(): string
    {
        return $this->url->getUrl('guard25/activity/index', ['_query' => ['event_type' => 'firewall_blocked']]);
    }

    public function blockedIpsUrl(): string
    {
        return $this->url->getUrl('guard25/blockedips/index');
    }
}
