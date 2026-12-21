<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

use Magento\Framework\App\ResourceConnection;

/**
 * Scan findings: one row per problem, reopened when it comes back, fixed when a complete check no longer sees it.
 */
class Findings
{
    public const OPEN = 'open';
    public const IGNORED = 'ignored';
    public const FIXED = 'fixed';
    public const ORDER = ['critical', 'high', 'medium', 'low'];

    private const TABLE = 'guard25_finding';

    public function __construct(private readonly ResourceConnection $resource)
    {
    }

    /**
     * Names of the checks, in the order the Scan page lists them.
     *
     * @return array<string, string>
     */
    public static function checks(): array
    {
        return [
            'malware' => (string) __('Malware in files'),
            'files' => (string) __('File changes'),
            'threats' => (string) __('Cloud threat check'),
            'server' => (string) __('Server and Magento setup'),
            'public_files' => (string) __('Public files'),
            'content' => (string) __('Injected scripts (Magecart)'),
            'passwords' => (string) __('Weak passwords'),
            'users' => (string) __('Admin accounts and API access'),
            'vulnerabilities' => (string) __('Known vulnerabilities'),
        ];
    }

    /**
     * Records a finding. True when it is new or came back after being fixed.
     */
    public function report(int $scanId, string $check, string $key, string $severity, string $title, string $detail, string $item = '', string $itemType = ''): bool
    {
        $connection = $this->resource->getConnection();
        $table = $this->table();
        $fkey = sha1($check . '|' . $key);
        $now = gmdate('Y-m-d H:i:s');
        $row = $connection->fetchRow($connection->select()->from($table, ['finding_id', 'status'])->where('fkey = ?', $fkey));
        $data = [
            'check_id' => substr($check, 0, 32),
            'severity' => in_array($severity, self::ORDER, true) ? $severity : 'medium',
            'title' => mb_substr(self::plain($title), 0, 255),
            'detail' => self::plain($detail),
            'item' => mb_substr($item, 0, 512),
            'item_type' => substr($itemType, 0, 20),
            'scan_id' => $scanId,
            'last_seen' => $now,
        ];
        if (!$row) {
            $connection->insert($table, $data + ['fkey' => $fkey, 'status' => self::OPEN, 'first_seen' => $now]);

            return true;
        }
        $reopened = $row['status'] === self::FIXED;
        if ($reopened) {
            $data['status'] = self::OPEN;
            $data['resolved_at'] = null;
        }
        $connection->update($table, $data, ['finding_id = ?' => (int) $row['finding_id']]);

        return $reopened;
    }

    /**
     * Whether the finding with this key is open.
     */
    public function isOpen(string $check, string $key): bool
    {
        $connection = $this->resource->getConnection();

        return (bool) $connection->fetchOne(
            $connection->select()->from($this->table(), ['finding_id'])
                ->where('fkey = ?', sha1($check . '|' . $key))->where('status = ?', self::OPEN)
        );
    }

    /**
     * Marks open findings of complete checks as fixed when this scan did not see them again.
     *
     * @param list<string> $checks
     */
    public function resolveUnseen(int $scanId, array $checks): int
    {
        if ($checks === []) {
            return 0;
        }

        return $this->resource->getConnection()->update(
            $this->table(),
            ['status' => self::FIXED, 'resolved_at' => gmdate('Y-m-d H:i:s')],
            ['status = ?' => self::OPEN, 'scan_id <> ?' => $scanId, 'check_id IN (?)' => $checks]
        );
    }

    public function fix(int $id): void
    {
        $this->resource->getConnection()->update(
            $this->table(),
            ['status' => self::FIXED, 'resolved_at' => gmdate('Y-m-d H:i:s')],
            ['finding_id = ?' => $id]
        );
    }

    /**
     * Marks the open findings of one check about one item as fixed.
     */
    public function fixItem(string $check, string $item): int
    {
        return $this->resource->getConnection()->update(
            $this->table(),
            ['status' => self::FIXED, 'resolved_at' => gmdate('Y-m-d H:i:s')],
            ['status = ?' => self::OPEN, 'check_id = ?' => $check, 'item = ?' => $item]
        );
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function query(string $status = self::OPEN, int $limit = 500, ?string $check = null): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->table())
            ->where('status = ?', $status)
            ->order(new \Zend_Db_Expr("FIELD(severity, 'critical', 'high', 'medium', 'low')"))
            ->order('last_seen DESC')
            ->limit(max(1, min(5000, $limit)));
        if ($check !== null) {
            $select->where('check_id = ?', $check);
        }

        return array_values($connection->fetchAll($select));
    }

    /**
     * Open findings per severity, plus total.
     *
     * @return array{critical: int, high: int, medium: int, low: int, total: int}
     */
    public function counts(): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchPairs(
            $connection->select()
                ->from($this->table(), ['severity', 'n' => new \Zend_Db_Expr('COUNT(*)')])
                ->where('status = ?', self::OPEN)
                ->group('severity')
        );
        $counts = array_fill_keys(self::ORDER, 0);
        foreach ($rows as $severity => $n) {
            if (isset($counts[$severity])) {
                $counts[$severity] = (int) $n;
            }
        }
        $counts['total'] = array_sum($counts);

        return $counts;
    }

    /**
     * Ignores an open finding or brings an ignored one back. False when nothing changed.
     */
    public function setIgnored(int $id, bool $ignore): bool
    {
        return $this->resource->getConnection()->update(
            $this->table(),
            ['status' => $ignore ? self::IGNORED : self::OPEN],
            ['finding_id = ?' => $id, 'status = ?' => $ignore ? self::OPEN : self::IGNORED]
        ) > 0;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get(int $id): ?array
    {
        $connection = $this->resource->getConnection();
        $row = $connection->fetchRow($connection->select()->from($this->table())->where('finding_id = ?', $id));

        return $row ?: null;
    }

    /**
     * Text without control characters. Not strip_tags(): titles such as "versions <2.4" must stay whole;
     * every place that shows findings escapes them.
     */
    private static function plain(string $text): string
    {
        return trim((string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/u', ' ', $text));
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
