<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\UrlInterface;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Firewall\EarlyFirewall;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\ClientIp;
use Solution25\Guard25\IpBlocking\Settings;
use Solution25\Guard25\Passwords\LeakedPasswords;
use Solution25\Guard25\ConfigLock\ConfigLock;
use Solution25\Guard25\Scan\Findings;
use Solution25\Guard25\Scan\Scanner;
use Solution25\Guard25\Scan\Vulnerabilities;
use Solution25\Guard25\TwoFactor\Status as TwoFactorStatus;

/**
 * guard25 → Dashboard (cards of the WooCommerce guard25 dashboard).
 */
class Dashboard implements ArgumentInterface
{
    private const DAY = 86400;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly AuthorizationInterface $authorization,
        private readonly EventLog $eventLog,
        private readonly UrlInterface $url,
        private readonly ClientIp $clientIp,
        private readonly Blocker $blocker,
        private readonly Settings $settings,
        private readonly TwoFactorStatus $twoFactor,
        private readonly EarlyFirewall $firewall,
        private readonly LeakedPasswords $leaked,
        private readonly Scanner $scanner,
        private readonly Findings $findings,
        private readonly Vulnerabilities $vulnerabilities,
        private readonly ConfigLock $lock
    ) {
    }

    /**
     * End of the server unlock (0: locked).
     */
    public function unlockedUntil(): int
    {
        return $this->lock->unlockedUntil();
    }

    /** @var array{last: array<string, mixed>|null, counts: array{critical: int, high: int, medium: int, low: int, total: int}}|null */
    private ?array $scanSummary = null;

    /**
     * @return array{enabled: bool, customers: bool, admins: list<array{id: int, name: string, times_found: int, flagged_at: string}>, customer_count: int}
     */
    public function leakedPasswords(): array
    {
        $enabled = $this->leaked->enabled(LeakedPasswords::ADMIN);

        return [
            'enabled' => $enabled,
            'customers' => $this->leaked->enabled(LeakedPasswords::CUSTOMER),
            'admins' => $enabled ? $this->leaked->flagged(LeakedPasswords::ADMIN, 5) : [],
            'customer_count' => $enabled ? $this->leaked->countFlagged(LeakedPasswords::CUSTOMER) : 0,
        ];
    }

    /**
     * @return array{state: string, label: string, detail: string}
     */
    public function firewall(): array
    {
        return $this->firewall->status();
    }

    /**
     * @return list<array{label: string, value: int, url: string}>
     */
    public function stats(): array
    {
        return [
            [
                'label' => (string) __('Failed logins, last 24 hours'),
                'value' => $this->eventLog->countRecent('login_failed', self::DAY),
                'url' => $this->activityUrl(['event_type' => 'login_failed']),
            ],
            [
                'label' => (string) __('IPs blocked now'),
                'value' => $this->blocker->countActive(),
                'url' => $this->url('guard25/blockedips/index'),
            ],
            [
                'label' => (string) __('Logins from new IP addresses, last 24 hours'),
                'value' => $this->eventLog->countRecent('new_ip_login', self::DAY),
                'url' => $this->activityUrl(['event_type' => 'new_ip_login']),
            ],
        ];
    }

    public function has(string $feature): bool
    {
        return $this->cloud->has($feature);
    }

    public function twoFactorEnabled(): bool
    {
        return $this->twoFactor->moduleEnabled();
    }

    /**
     * Active admin accounts that have not set up two-factor login (at most 5).
     *
     * @return list<string>
     */
    public function twoFactorMissing(): array
    {
        try {
            return array_slice(array_column($this->twoFactor->missing(), 'username'), 0, 5);
        } catch (\Throwable) {
            return [];
        }
    }

    public function myIp(): string
    {
        return $this->clientIp->get();
    }

    /**
     * @return array{status: string, attempts: int, window: string, duration: string, scope: string, allowlisted: bool}
     */
    public function loginProtection(): array
    {
        $status = $this->settings->emergencyOff() ? 'emergency' : ($this->settings->blockingEnabled() ? 'on' : 'off');
        $ip = $this->clientIp->get();

        return [
            'status' => $status,
            'attempts' => $this->settings->maxAttempts(),
            'window' => (string) (Settings::windowChoices()[$this->settings->windowMinutes()] ?? ''),
            'duration' => (string) (Settings::durationChoices()[$this->settings->durationMinutes()] ?? ''),
            'scope' => $this->settings->scope(),
            'allowlisted' => $ip !== '' && $this->blocker->isAllowlisted($ip),
        ];
    }

    /**
     * @return array{checked: int, affected: int|null}|null
     */
    /**
     * Known vulnerabilities from the last check (null: never checked).
     *
     * @return array{checked: int, items: list<array<string, string>>}|null
     */
    public function vulnerabilities(): ?array
    {
        $state = $this->vulnerabilities->state();

        return $state['checked_at'] > 0 ? ['checked' => $state['checked_at'], 'items' => $state['affected']] : null;
    }

    /**
     * @return array{last: array<string, mixed>|null, counts: array{critical: int, high: int, medium: int, low: int, total: int}}
     */
    public function scan(): array
    {
        return $this->scanSummary ??= ['last' => $this->scanner->last(), 'counts' => $this->findings->counts()];
    }

    /**
     * Whether the admin may read the activity log, which names usernames and IP addresses.
     */
    public function canSeeActivity(): bool
    {
        return $this->authorization->isAllowed('Solution25_Guard25::activity');
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function recent(): array
    {
        return $this->eventLog->query(['per_page' => 10])['items'];
    }

    /**
     * @param array<string, string> $filters
     */
    public function activityUrl(array $filters = []): string
    {
        return $this->url->getUrl('guard25/activity/index', ['_query' => $filters]);
    }

    public function url(string $route): string
    {
        return $this->url->getUrl($route);
    }
}
