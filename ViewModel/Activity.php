<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\EventLog\EventLog;

/**
 * guard25 → Activity Log: filters, sorting and paging read from the query string.
 */
class Activity implements ArgumentInterface
{
    private const FILTERS = ['severity', 'event_type', 'ip', 's', 'orderby', 'order'];

    /** @var array{items: list<array<string, mixed>>, total: int}|null */
    private ?array $result = null;

    public function __construct(
        private readonly EventLog $eventLog,
        private readonly RequestInterface $request,
        private readonly UrlInterface $url,
        private readonly TimezoneInterface $timezone,
        private readonly AuthorizationInterface $authorization
    ) {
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
        return max(1, (int) ceil($this->result()['total'] / EventLog::PER_PAGE));
    }

    public function filter(string $name): string
    {
        $value = $this->request->getParam($name, '');

        return is_string($value) ? mb_substr(trim($value), 0, 200) : '';
    }

    /**
     * @return array<string, string>
     */
    public function severities(): array
    {
        return array_map('strval', EventLog::severities());
    }

    /**
     * @return array<string, string>
     */
    public function eventTypes(): array
    {
        return array_map('strval', EventLog::eventTypes());
    }

    public function typeLabel(string $type): string
    {
        return $this->eventTypes()[$type] ?? $type;
    }

    public function time(string $utc): string
    {
        try {
            return $this->timezone->formatDateTime(
                new \DateTimeImmutable($utc, new \DateTimeZone('UTC')),
                \IntlDateFormatter::MEDIUM,
                \IntlDateFormatter::MEDIUM
            );
        } catch (\Throwable) {
            return $utc;
        }
    }

    public function userUrl(mixed $userId): string
    {
        $id = (int) $userId;
        if ($id === 0 || !$this->authorization->isAllowed('Magento_User::acl_users')) {
            return '';
        }

        return $this->url->getUrl('adminhtml/user/edit', ['user_id' => $id]);
    }

    public function formUrl(): string
    {
        return $this->url->getUrl('guard25/activity/index');
    }

    /**
     * URL of this screen with the current filters, changed by $changes ('' removes a filter).
     *
     * @param array<string, string|int> $changes
     */
    public function link(array $changes = []): string
    {
        $query = [];
        foreach (self::FILTERS as $name) {
            $query[$name] = $this->filter($name);
        }
        $query = array_filter(array_merge($query, array_map('strval', $changes)), static fn ($value) => $value !== '');
        if (($query['p'] ?? '') === '1') {
            unset($query['p']);
        }

        return $this->url->getUrl('guard25/activity/index', ['_query' => $query]);
    }

    /**
     * Link of a sortable column header: same column toggles the order.
     *
     * @return array{url: string, active: bool, order: string}
     */
    public function sort(string $column): array
    {
        $current = $this->filter('orderby') !== '' ? $this->filter('orderby') : 'created_at';
        $order = strtoupper($this->filter('order')) === 'ASC' ? 'ASC' : 'DESC';
        $active = $current === $column;
        $next = $active && $order === 'DESC' ? 'ASC' : 'DESC';

        return [
            'url' => $this->link(['orderby' => $column, 'order' => strtolower($next), 'p' => '']),
            'active' => $active,
            'order' => $active ? strtolower($order) : '',
        ];
    }

    public function isFiltered(): bool
    {
        return $this->filter('severity') . $this->filter('event_type') . $this->filter('ip') . $this->filter('s') !== '';
    }

    /**
     * @return array{items: list<array<string, mixed>>, total: int}
     */
    private function result(): array
    {
        return $this->result ??= $this->eventLog->query([
            'severity' => $this->filter('severity'),
            'event_type' => $this->filter('event_type'),
            'ip' => $this->filter('ip'),
            'search' => $this->filter('s'),
            'orderby' => $this->filter('orderby'),
            'order' => $this->filter('order'),
            'page' => max(1, (int) $this->request->getParam('p', 1)),
            'per_page' => EventLog::PER_PAGE,
        ]);
    }
}
