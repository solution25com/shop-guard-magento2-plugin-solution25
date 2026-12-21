<?php

declare(strict_types=1);

namespace Solution25\Guard25\Passwords;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Store\Model\StoreManagerInterface;

/**
 * Finds administrators whose password is one attackers try first: the most common passwords, the
 * username, the shop name, with the usual endings. Only the stored hashes are tested, here on the server;
 * no password or hash leaves the shop and the matching password is never shown.
 */
class WeakPasswordAudit
{
    public const COMMON = [
        'admin', 'admin123', 'admin1234', 'admin12345', 'administrator', 'magento', 'magento2', 'magento123',
        'password', 'password1', 'password123', 'passw0rd', 'p@ssw0rd', 'p@ssword1', '123456', '12345678',
        '123456789', '1234567890', '12345', 'qwerty', 'qwerty123', 'qwertz', 'abc123', 'letmein', 'welcome',
        'welcome1', 'shop', 'shop123', 'store', 'store123', 'test', 'test123', 'demo', 'demo123', 'changeme',
        'secret', 'iloveyou', 'sunshine', 'monkey', 'dragon', '111111', '000000', 'Summer2026', 'Winter2026',
    ];
    private const ENDINGS = ['', '1', '12', '123', '1234', '!', '2025', '2026'];

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly EncryptorInterface $encryptor,
        private readonly StoreManagerInterface $storeManager
    ) {
    }

    /**
     * Active administrators with a guessable password.
     *
     * @return list<array{id: int, username: string, reason: string}>
     */
    public function run(): array
    {
        return $this->runFrom(0, null)['found'];
    }

    /**
     * Tests the administrators after $fromId until $deadline (microtime); testing hashes is slow on purpose.
     *
     * @return array{found: list<array{id: int, username: string, reason: string}>, last: int, done: bool}
     */
    public function runFrom(int $fromId, ?float $deadline): array
    {
        $connection = $this->resource->getConnection();
        $users = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('admin_user'), ['user_id', 'username', 'firstname', 'lastname', 'email', 'password'])
                ->where('is_active = 1')
                ->where('user_id > ?', $fromId)
                ->order('user_id ASC')
                ->limit(500)
        );
        $found = [];
        $last = $fromId;
        foreach ($users as $user) {
            if ($deadline !== null && microtime(true) >= $deadline) {
                return ['found' => $found, 'last' => $last, 'done' => false];
            }
            $reason = $this->weakness($user);
            if ($reason !== null) {
                $found[] = ['id' => (int) $user['user_id'], 'username' => (string) $user['username'], 'reason' => $reason];
            }
            $last = (int) $user['user_id'];
        }

        return ['found' => $found, 'last' => $last, 'done' => true];
    }

    /**
     * @param array<string, mixed> $user
     */
    private function weakness(array $user): ?string
    {
        $hash = (string) $user['password'];
        if ($hash === '') {
            return null;
        }
        foreach (self::COMMON as $candidate) {
            foreach ([$candidate, ucfirst($candidate)] as $variant) {
                if ($this->matches($variant, $hash)) {
                    return 'common';
                }
            }
        }
        foreach ($this->personal($user) as $base) {
            foreach (self::ENDINGS as $ending) {
                foreach (array_unique([$base . $ending, ucfirst($base) . $ending]) as $variant) {
                    if ($this->matches($variant, $hash)) {
                        return 'personal';
                    }
                }
            }
        }

        return null;
    }

    /**
     * The username, the names, the email name and the shop name, lowercased.
     *
     * @param array<string, mixed> $user
     * @return list<string>
     */
    private function personal(array $user): array
    {
        $words = [
            (string) $user['username'],
            (string) $user['firstname'],
            (string) $user['lastname'],
            strstr((string) $user['email'], '@', true) ?: '',
        ];
        try {
            $words[] = (string) $this->storeManager->getStore()->getFrontendName();
            $words[] = (string) parse_url((string) $this->storeManager->getStore()->getBaseUrl(), PHP_URL_HOST);
        } catch (\Throwable) {
            // No store: names only.
        }
        $bases = [];
        foreach ($words as $word) {
            $word = strtolower(trim($word));
            foreach ([$word, (string) preg_replace('/[^a-z0-9]/', '', $word), (string) preg_replace('/^www\.|\..*$/', '', $word)] as $base) {
                if (strlen($base) >= 3 && strlen($base) <= 40) {
                    $bases[$base] = true;
                }
            }
        }

        return array_keys($bases);
    }

    private function matches(#[\SensitiveParameter] string $candidate, string $hash): bool
    {
        try {
            return $this->encryptor->isValidHash($candidate, $hash);
        } catch (\Throwable) {
            return false;
        }
    }
}
