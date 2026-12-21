<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\ClientIp;
use Solution25\Guard25\IpBlocking\Settings;

/**
 * guard25 → Blocked IPs: blocked now, and addresses with failed logins that are not blocked (yet).
 */
class BlockedIps implements ArgumentInterface
{
    /** @var array{items: list<array<string, mixed>>, total: int}|null */
    private ?array $result = null;

    public function __construct(
        private readonly Blocker $blocker,
        private readonly Settings $settings,
        private readonly ClientIp $clientIp,
        private readonly RequestInterface $request,
        private readonly UrlInterface $url
    ) {
    }

    public function view(): string
    {
        return $this->request->getParam('view') === 'attempts' ? 'attempts' : 'blocked';
    }

    public function search(): string
    {
        $search = $this->request->getParam('s', '');

        return is_string($search) ? mb_substr(trim($search), 0, 64) : '';
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function items(): array
    {
        return $this->result()['items'];
    }

    public function total(): int
    {
        return $this->result()['total'];
    }

    public function page(): int
    {
        return min(max(1, (int) $this->request->getParam('p', 1)), $this->pages());
    }

    public function pages(): int
    {
        return max(1, (int) ceil($this->result()['total'] / Blocker::PER_PAGE));
    }

    public function countActive(): int
    {
        return $this->blocker->countActive();
    }

    public function blockingEnabled(): bool
    {
        return $this->settings->blockingEnabled();
    }

    public function emergencyOff(): bool
    {
        return $this->settings->emergencyOff();
    }

    /**
     * @return array<int, string>
     */
    public function durations(): array
    {
        return array_map('strval', Settings::durationChoices());
    }

    public function myIp(): string
    {
        return $this->clientIp->get();
    }

    public function time(?string $utc): string
    {
        return $this->blocker->formatUtc($utc);
    }

    public function link(array $query = []): string
    {
        $query = array_filter(array_map('strval', $query), static fn (string $value): bool => $value !== '');

        return $this->url->getUrl('guard25/blockedips/index', ['_query' => $query]);
    }

    public function blockUrl(): string
    {
        return $this->url->getUrl('guard25/blockedips/block');
    }

    public function unblockUrl(): string
    {
        return $this->url->getUrl('guard25/blockedips/unblock');
    }

    public function activityUrl(string $ip): string
    {
        return $this->url->getUrl('guard25/activity/index', ['_query' => ['ip' => $ip]]);
    }

    public function settingsUrl(): string
    {
        return $this->url->getUrl('guard25/settings/index');
    }

    /**
     * @return array{items: list<array<string, mixed>>, total: int}
     */
    private function result(): array
    {
        return $this->result ??= $this->blocker->query([
            'view' => $this->view(),
            'search' => $this->search(),
            'page' => max(1, (int) $this->request->getParam('p', 1)),
        ]);
    }
}
