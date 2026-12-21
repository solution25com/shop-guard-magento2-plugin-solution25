<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\CacheInterface;

/**
 * The guard25 for Magento plans for the License page, from the public catalog of the license service
 * (GET /v1/catalog). Plan names, prices and card texts live on the service, so a plan edit needs no module release.
 * Cached for an hour; a failed load is retried after five minutes.
 */
class PlanCatalog
{
    public const CACHE_KEY = 'guard25_plan_catalog';
    private const CACHE_SECONDS = 3600;
    private const RETRY_SECONDS = 300;
    private const MAX_PLANS = 12;
    private const MAX_HIGHLIGHTS = 12;
    private const MAX_TEXT = 200;

    public function __construct(
        private readonly Client $client,
        private readonly CacheInterface $cache
    ) {
    }

    /**
     * @return array{available: bool, plans: list<array<string, mixed>>}
     */
    public function get(): array
    {
        $cached = $this->cache->load(self::CACHE_KEY);
        if (is_string($cached)) {
            $decoded = json_decode($cached, true);
            if (is_array($decoded) && is_bool($decoded['available'] ?? null) && is_array($decoded['plans'] ?? null)) {
                return $decoded;
            }
        }
        $response = $this->client->get('/v1/catalog');
        $catalog = $response['status'] === 200 ? self::normalize($response['body']) : self::unavailable();
        $this->cache->save(
            (string) json_encode($catalog),
            self::CACHE_KEY,
            [],
            $catalog['available'] ? self::CACHE_SECONDS : self::RETRY_SECONDS
        );

        return $catalog;
    }

    /**
     * @param array<string, mixed> $body
     * @return array{available: bool, plans: list<array<string, mixed>>}
     */
    public static function normalize(array $body): array
    {
        $product = null;
        foreach (is_array($body['products'] ?? null) ? $body['products'] : [] as $entry) {
            if (is_array($entry) && ($entry['id'] ?? null) === Cloud::PRODUCT) {
                $product = $entry;
                break;
            }
        }
        $plans = [];
        foreach (is_array($product['plans'] ?? null) ? array_slice($product['plans'], 0, self::MAX_PLANS) : [] as $plan) {
            $normalized = is_array($plan) ? self::plan($plan) : null;
            if ($normalized !== null) {
                $plans[] = $normalized;
            }
        }

        return $plans === [] ? self::unavailable() : ['available' => true, 'plans' => $plans];
    }

    /**
     * @return array{available: bool, plans: list<array<string, mixed>>}
     */
    private static function unavailable(): array
    {
        return ['available' => false, 'plans' => []];
    }

    /**
     * @param array<mixed> $plan
     * @return array<string, mixed>|null
     */
    private static function plan(array $plan): ?array
    {
        $id = $plan['id'] ?? null;
        $name = self::text($plan['name'] ?? null);
        if (!is_string($id) || preg_match('/^[a-z][a-z0-9_-]{0,31}$/', $id) !== 1 || $name === '') {
            return null;
        }
        $highlights = [];
        foreach (is_array($plan['highlights'] ?? null) ? array_slice($plan['highlights'], 0, self::MAX_HIGHLIGHTS) : [] as $highlight) {
            $text = self::localized($highlight);
            if ($text['en'] !== '') {
                $highlights[] = $text;
            }
        }

        return [
            'id' => $id,
            'name' => $name,
            'price' => self::price($plan['price'] ?? null),
            'features' => array_values(array_intersect(Cloud::FEATURES, is_array($plan['features'] ?? null) ? $plan['features'] : [])),
            'tagline' => self::localized($plan['tagline'] ?? null),
            'audience' => self::localized($plan['audience'] ?? null),
            'highlights' => $highlights,
            'recommended' => ($plan['recommended'] ?? false) === true,
        ];
    }

    /**
     * @return array{amount: int, currency: string}|null
     */
    private static function price(mixed $price): ?array
    {
        if (!is_array($price)) {
            return null;
        }
        $amount = $price['amount'] ?? null;
        $currency = $price['currency'] ?? null;
        if (!is_int($amount) || $amount < 0 || !is_string($currency) || preg_match('/^[A-Z]{3}$/', $currency) !== 1
            || ($price['interval'] ?? null) !== 'year') {
            return null;
        }

        return ['amount' => $amount, 'currency' => $currency];
    }

    /**
     * @return array{en: string, de: string}
     */
    private static function localized(mixed $value): array
    {
        $value = is_array($value) ? $value : [];

        return ['en' => self::text($value['en'] ?? null), 'de' => self::text($value['de'] ?? null)];
    }

    private static function text(mixed $value): string
    {
        if (!is_string($value)) {
            return '';
        }

        return mb_substr(trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $value)), 0, self::MAX_TEXT);
    }
}
