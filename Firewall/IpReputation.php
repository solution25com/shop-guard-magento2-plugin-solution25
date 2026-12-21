<?php

declare(strict_types=1);

namespace Solution25\Guard25\Firewall;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Event\ManagerInterface as EventManager;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\IpRange;

/**
 * IP reputation (POST /v1/ip-reputation): reports the addresses this shop blocked and receives the list of
 * addresses that attack many guard25 shops. Listed addresses cannot log in here. Private and reserved
 * addresses, and any address an administrator logged in from in the last 30 days, are never listed.
 */
class IpReputation
{
    public const STATE_KEY = 'ip_reputation';
    public const ADMIN_STATE_KEY = 'admin_ips';
    private const MAX_REPORTS = 500;
    private const MAX_ENTRIES = 100000;
    private const MAX_ADMIN_IPS = 10;
    private const ADMIN_IP_DAYS = 30;
    private const MIN_PREFIX_V4 = 8;
    private const MIN_PREFIX_V6 = 19;
    public const NOT_PUBLIC = ['100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15', 'fc00::/7', 'fe80::/10'];

    /** @var array<string, int>|null */
    private ?array $feed = null;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services,
        private readonly StateStore $store,
        private readonly ResourceConnection $resource,
        private readonly Blocker $blocker,
        private readonly EventManager $eventManager
    ) {
    }

    /**
     * Sends new blocks and fetches the list (cron).
     *
     * @return string updated, unchanged, skipped or failed
     */
    public function sync(): string
    {
        if (!$this->cloud->isLicensed() || !$this->cloud->has('ip_reputation')) {
            return 'skipped';
        }
        $state = $this->state();
        $reports = $this->reports($state);
        $response = $this->services->call('ip_reputation', '/v1/ip-reputation', [
            'version' => $state['version'] !== '' ? $state['version'] : null,
            'reports' => $reports['reports'],
        ]);
        if ($response['status'] !== 200) {
            $this->services->failed('ip_reputation', $response);

            return $response['status'] < 0 ? 'skipped' : 'failed';
        }
        $this->services->succeeded('ip_reputation');
        $answer = $response['body'];
        $version = is_string($answer['version'] ?? null) && preg_match('/^[A-Za-z0-9._:-]{0,64}$/', $answer['version']) === 1
            ? $answer['version'] : '';
        $before = $state['entries'];
        $state['cursor'] = max($state['cursor'], $reports['last_id']);
        $state['synced_at'] = time();
        $state['reported'] = count($reports['reports']);
        if (empty($answer['unchanged'])) {
            $state['entries'] = self::cleanEntries(is_array($answer['entries'] ?? null) ? $answer['entries'] : []);
            $state['version'] = $version;
        } elseif ($version !== '') {
            $state['version'] = $version;
        }
        $this->store->set(self::STATE_KEY, $state);
        $this->feed = null;
        if ($state['entries'] !== $before) {
            $this->eventManager->dispatch('guard25_ip_blocks_changed');

            return 'updated';
        }

        return 'unchanged';
    }

    /**
     * Known attackers: address or network => 1, without the addresses administrators used.
     *
     * @return array<string, int>
     */
    public function feed(): array
    {
        if (!$this->cloud->has('ip_reputation')) {
            return [];
        }
        if ($this->feed !== null) {
            return $this->feed;
        }
        $admins = array_keys($this->adminIps());
        $feed = [];
        foreach ($this->state()['entries'] as $entry) {
            if ($admins !== [] && self::coversAny($entry, $admins)) {
                continue;
            }
            $feed[$entry] = 1;
        }

        return $this->feed = $feed;
    }

    public function lists(string $ip): bool
    {
        $ip = IpRange::normalize($ip);
        if ($ip === '' || !self::isPublic($ip)) {
            return false;
        }
        $feed = $this->feed();
        if (isset($feed[$ip])) {
            return true;
        }
        foreach (array_keys($feed) as $entry) {
            if (str_contains($entry, '/') && IpRange::inRange($ip, $entry)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Remembers the address of an administrator who logged in, so the list never locks them out.
     */
    public function rememberAdmin(string $ip): void
    {
        $ip = IpRange::normalize($ip);
        if ($ip === '' || !$this->cloud->has('ip_reputation')) {
            return;
        }
        $ips = $this->adminIps();
        $known = isset($ips[$ip]) && $ips[$ip] > time() - 86400;
        $ips[$ip] = time();
        arsort($ips);
        $ips = array_slice($ips, 0, self::MAX_ADMIN_IPS, true);
        $this->store->set(self::ADMIN_STATE_KEY, $ips);
        $this->feed = null;
        if (!$known && $this->coveredByList($ip)) {
            $this->eventManager->dispatch('guard25_ip_blocks_changed');
        }
    }

    /**
     * Addresses administrators logged in from in the last 30 days: ip => time.
     *
     * @return array<string, int>
     */
    public function adminIps(): array
    {
        $cutoff = time() - self::ADMIN_IP_DAYS * 86400;
        $ips = [];
        foreach ($this->store->get(self::ADMIN_STATE_KEY) as $ip => $at) {
            $ip = IpRange::normalize((string) $ip);
            if ($ip !== '' && (int) $at >= $cutoff) {
                $ips[$ip] = (int) $at;
            }
        }

        return $ips;
    }

    /**
     * @return array{version: string, entries: list<string>, cursor: int, synced_at: int, reported: int}
     */
    public function state(): array
    {
        $state = $this->store->get(self::STATE_KEY);

        return [
            'version' => (string) ($state['version'] ?? ''),
            'entries' => array_values(array_filter((array) ($state['entries'] ?? []), 'is_string')),
            'cursor' => (int) ($state['cursor'] ?? 0),
            'synced_at' => (int) ($state['synced_at'] ?? 0),
            'reported' => (int) ($state['reported'] ?? 0),
        ];
    }

    public static function isPublic(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false
            && !IpRange::inRanges($ip, self::NOT_PUBLIC);
    }

    /**
     * Feed entries checked and normalized: public addresses and networks with a sensible prefix.
     *
     * @param array<int|string, mixed> $entries
     * @return list<string>
     */
    public static function cleanEntries(array $entries): array
    {
        $clean = [];
        foreach ($entries as $entry) {
            if (count($clean) >= self::MAX_ENTRIES) {
                break;
            }
            if (!is_string($entry) || strlen($entry) > 64) {
                continue;
            }
            $entry = IpRange::normalizeRange($entry);
            if ($entry === '') {
                continue;
            }
            if (str_contains($entry, '/')) {
                [$base, $bits] = explode('/', $entry, 2);
                $v6 = str_contains($base, ':');
                $bits = (int) $bits;
                if ($bits < ($v6 ? self::MIN_PREFIX_V6 : self::MIN_PREFIX_V4) || !self::isPublic($base)) {
                    continue;
                }
                if ($bits === ($v6 ? 128 : 32)) {
                    $entry = $base;
                }
            } elseif (!self::isPublic($entry)) {
                continue;
            }
            $clean[$entry] = true;
        }
        $clean = array_keys($clean);
        sort($clean);

        return $clean;
    }

    /**
     * The address, or the /64 network of an IPv6 address.
     */
    public static function network(string $ip): string
    {
        if (!str_contains($ip, ':')) {
            return $ip;
        }
        $packed = inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16) {
            return $ip;
        }
        $base = inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8));

        return $base === false ? $ip : $base . '/64';
    }

    /**
     * Blocks since the last sync, oldest first; the first sync sends those of the last day.
     *
     * @param array{cursor: int, synced_at: int} $state
     * @return array{reports: list<array{ip: string, reason: string, at: string}>, last_id: int}
     */
    private function reports(array $state): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName('guard25_event'), ['event_id', 'event_type', 'context', 'created_at'])
            ->where('event_id > ?', $state['cursor'])
            ->where('event_type IN (?)', ['ip_blocked', 'ip_blocked_manual'])
            ->order('event_id ASC')
            ->limit(self::MAX_REPORTS);
        if ($state['cursor'] === 0 && $state['synced_at'] === 0) {
            $select->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - 86400));
        }
        $reports = [];
        $lastId = $state['cursor'];
        foreach ($connection->fetchAll($select) as $row) {
            $lastId = max($lastId, (int) $row['event_id']);
            $context = json_decode((string) $row['context'], true);
            $context = is_array($context) ? $context : [];
            $ip = IpRange::normalize((string) ($context['target'] ?? ''));
            if ($ip === '' || !self::isPublic($ip) || $this->blocker->isAllowlisted($ip)) {
                continue;
            }
            $reason = $row['event_type'] === 'ip_blocked_manual' ? 'manual' : match ((string) ($context['source'] ?? '')) {
                'storefront', 'api', 'graphql' => 'storefront_login',
                'probe' => 'probe',
                default => 'admin_login',
            };
            $network = self::network($ip);
            $time = strtotime($row['created_at'] . ' UTC');
            $reports[$network . '|' . $reason] = [
                'ip' => $network,
                'reason' => $reason,
                'at' => gmdate('Y-m-d\TH:i:s\Z', $time === false ? time() : $time),
            ];
        }

        return ['reports' => array_values($reports), 'last_id' => $lastId];
    }

    private function coveredByList(string $ip): bool
    {
        foreach ($this->state()['entries'] as $entry) {
            if ($entry === $ip || (str_contains($entry, '/') && IpRange::inRange($ip, $entry))) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param list<string> $ips
     */
    private static function coversAny(string $entry, array $ips): bool
    {
        foreach ($ips as $ip) {
            if ($entry === $ip || (str_contains($entry, '/') && IpRange::inRange($ip, $entry))) {
                return true;
            }
        }

        return false;
    }
}
