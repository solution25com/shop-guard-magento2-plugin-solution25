<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\ResourceConnection;

/**
 * Internal state of guard25 (license, cloud services) in guard25_state. Not exposed to any API.
 */
class StateStore
{
    private const TABLE = 'guard25_state';

    public function __construct(private readonly ResourceConnection $resource)
    {
    }

    /**
     * @return array<string, mixed>
     */
    public function get(string $key): array
    {
        $connection = $this->resource->getConnection();
        $value = $connection->fetchOne(
            $connection->select()
                ->from($this->resource->getTableName(self::TABLE), ['state_value'])
                ->where('state_key = ?', $key)
        );
        $decoded = is_string($value) ? json_decode($value, true) : null;

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<string, mixed> $value
     */
    public function set(string $key, array $value): void
    {
        $this->resource->getConnection()->insertOnDuplicate(
            $this->resource->getTableName(self::TABLE),
            ['state_key' => $key, 'state_value' => json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)],
            ['state_value']
        );
    }

    public function delete(string $key): void
    {
        $this->resource->getConnection()->delete(
            $this->resource->getTableName(self::TABLE),
            ['state_key = ?' => $key]
        );
    }
}
