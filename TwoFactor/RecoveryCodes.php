<?php

declare(strict_types=1);

namespace Solution25\Guard25\TwoFactor;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Encryption\EncryptorInterface;

/**
 * Ten single-use recovery codes per admin, for when the authenticator app is lost. Only keyed hashes
 * (HMAC with the store's crypt key) are stored; the plain codes are shown once.
 */
class RecoveryCodes
{
    public const COUNT = 10;
    public const LOW = 3;
    private const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
    private const TABLE = 'guard25_recovery_code';

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly EncryptorInterface $encryptor
    ) {
    }

    /**
     * Replaces the codes of a user and returns the new plain codes (xxxxx-xxxxx).
     *
     * @return list<string>
     */
    public function generate(int $userId): array
    {
        $connection = $this->resource->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        $codes = [];
        $rows = [];
        $max = strlen(self::ALPHABET) - 1;
        for ($i = 0; $i < self::COUNT; $i++) {
            $code = '';
            for ($j = 0; $j < 10; $j++) {
                $code .= self::ALPHABET[random_int(0, $max)];
            }
            $codes[] = substr($code, 0, 5) . '-' . substr($code, 5);
            $rows[] = ['user_id' => $userId, 'code_hash' => $this->hash($code), 'created_at' => $now];
        }
        $connection->beginTransaction();
        try {
            $connection->delete($this->table(), ['user_id = ?' => $userId]);
            $connection->insertMultiple($this->table(), $rows);
            $connection->commit();
        } catch (\Throwable $e) {
            $connection->rollBack();
            throw $e;
        }

        return $codes;
    }

    public function count(int $userId): int
    {
        $connection = $this->resource->getConnection();

        return (int) $connection->fetchOne(
            $connection->select()->from($this->table(), ['COUNT(*)'])->where('user_id = ?', $userId)
        );
    }

    /**
     * @return array<int, int> Unused codes by user ID.
     */
    public function counts(): array
    {
        $connection = $this->resource->getConnection();

        return array_map('intval', $connection->fetchPairs(
            $connection->select()->from($this->table(), ['user_id', 'COUNT(*)'])->group('user_id')
        ));
    }

    /**
     * Checks a code and removes it when it matches. Returns the number of codes left, or null.
     */
    public function use(int $userId, string $code): ?int
    {
        $code = self::clean($code);
        if (strlen($code) !== 10) {
            return null;
        }
        $hash = $this->hash($code);
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchPairs(
            $connection->select()->from($this->table(), ['code_id', 'code_hash'])->where('user_id = ?', $userId)
        );
        foreach ($rows as $id => $stored) {
            if (hash_equals((string) $stored, $hash)) {
                // Deleting decides who wins when the same code is sent twice at once.
                if ($connection->delete($this->table(), ['code_id = ?' => (int) $id]) === 0) {
                    return null;
                }

                return count($rows) - 1;
            }
        }

        return null;
    }

    public function delete(int $userId): void
    {
        $this->resource->getConnection()->delete($this->table(), ['user_id = ?' => $userId]);
    }

    /**
     * Whether the input has the shape of a recovery code (not a 6-digit app code).
     */
    public static function looksLikeCode(string $input): bool
    {
        return strlen(self::clean($input)) === 10;
    }

    private static function clean(string $code): string
    {
        return (string) preg_replace('/[^a-z0-9]/', '', strtolower($code));
    }

    private function hash(string $code): string
    {
        return $this->encryptor->hash('guard25-recovery|' . $code);
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
