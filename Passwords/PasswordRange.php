<?php

declare(strict_types=1);

namespace Solution25\Guard25\Passwords;

use Magento\Framework\App\CacheInterface;
use Solution25\Guard25\Cloud\Services;

/**
 * How often a password appears in known data breaches (guard25 cloud, POST /v1/passwords/range, backed by
 * Have I Been Pwned). k-anonymity: only the first 5 characters of the SHA-1 hash leave the shop; the
 * match is done here. Ranges are cached for a day.
 */
class PasswordRange
{
    private const CACHE_PREFIX = 'guard25_pwrange_';
    private const CACHE_TAG = 'GUARD25_PWRANGE';
    private const CACHE_SECONDS = 86400;

    /** @var array<string, int> */
    private array $results = [];

    public function __construct(
        private readonly Services $services,
        private readonly CacheInterface $cache
    ) {
    }

    /**
     * @return int|null times seen (0 = not found), or null when the service could not answer
     */
    public function timesSeen(#[\SensitiveParameter] string $password): ?int
    {
        if ($password === '') {
            return 0;
        }
        $hash = strtoupper(sha1($password));
        if (isset($this->results[$hash])) {
            return $this->results[$hash];
        }
        $prefix = substr($hash, 0, 5);
        $suffixes = $this->range($prefix);
        if ($suffixes === null) {
            return null;
        }

        return $this->results[$hash] = self::count($suffixes, substr($hash, 5));
    }

    /**
     * Count for a hash suffix in a range answer ("SUFFIX:COUNT" lines; padding lines count 0).
     */
    public static function count(string $suffixes, string $suffix): int
    {
        foreach (preg_split('/\r\n|\r|\n/', $suffixes) ?: [] as $line) {
            $parts = explode(':', trim($line), 2);
            if (count($parts) === 2 && hash_equals(strtoupper($suffix), strtoupper($parts[0]))) {
                return max(0, (int) $parts[1]);
            }
        }

        return 0;
    }

    private function range(string $prefix): ?string
    {
        $cached = $this->cache->load(self::CACHE_PREFIX . $prefix);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }
        $response = $this->services->call('leaked_passwords', '/v1/passwords/range', ['prefix' => $prefix], 4);
        $suffixes = $response['body']['suffixes'] ?? null;
        if ($response['status'] !== 200 || !is_string($suffixes) || strtoupper((string) ($response['body']['prefix'] ?? '')) !== $prefix) {
            $this->services->failed('leaked_passwords', $response);

            return null;
        }
        $this->services->succeeded('leaked_passwords');
        if (strlen($suffixes) <= 1048576) {
            $this->cache->save($suffixes, self::CACHE_PREFIX . $prefix, [self::CACHE_TAG], self::CACHE_SECONDS);
        }

        return $suffixes;
    }
}
