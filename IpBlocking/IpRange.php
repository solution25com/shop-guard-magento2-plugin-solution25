<?php

declare(strict_types=1);

namespace Solution25\Guard25\IpBlocking;

/**
 * IP address and CIDR helpers (IPv4 and IPv6).
 */
class IpRange
{
    /**
     * Valid, normalized address ('' when invalid). IPv4-mapped IPv6 (::ffff:1.2.3.4) becomes plain IPv4.
     */
    public static function normalize(mixed $ip): string
    {
        $ip = trim((string) $ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return '';
        }
        $packed = inet_pton($ip);
        if ($packed === false) {
            return '';
        }
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $packed = substr($packed, 12);
        }
        $normalized = inet_ntop($packed);

        return $normalized === false ? '' : $normalized;
    }

    /**
     * Valid, normalized address or CIDR range ('' when invalid).
     */
    public static function normalizeRange(mixed $range): string
    {
        $range = trim((string) $range);
        if (!str_contains($range, '/')) {
            return self::normalize($range);
        }
        [$subnet, $bits] = explode('/', $range, 2);
        $subnet = self::normalize($subnet);
        if ($subnet === '' || !ctype_digit($bits)) {
            return '';
        }
        $max = str_contains($subnet, ':') ? 128 : 32;
        $bits = (int) $bits;

        return $bits > $max ? '' : $subnet . '/' . $bits;
    }

    /**
     * @param iterable<string> $ranges
     */
    public static function inRanges(string $ip, iterable $ranges): bool
    {
        foreach ($ranges as $range) {
            if (self::inRange($ip, $range)) {
                return true;
            }
        }

        return false;
    }

    public static function inRange(string $ip, string $range): bool
    {
        $ip = self::normalize($ip);
        $range = self::normalizeRange($range);
        if ($ip === '' || $range === '') {
            return false;
        }
        if (!str_contains($range, '/')) {
            return $ip === $range;
        }
        [$subnet, $bits] = explode('/', $range, 2);
        $ipBin = (string) inet_pton($ip);
        $subnetBin = (string) inet_pton($subnet);
        if (strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }
        $bits = (int) $bits;
        $bytes = intdiv($bits, 8);
        $remainder = $bits % 8;
        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subnetBin, 0, $bytes)) {
            return false;
        }
        if ($remainder > 0) {
            $mask = (0xFF << (8 - $remainder)) & 0xFF;
            if ((ord($ipBin[$bytes]) & $mask) !== (ord($subnetBin[$bytes]) & $mask)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Parses a list (lines, commas or spaces) into valid, unique ranges.
     *
     * @return array{valid: list<string>, invalid: list<string>}
     */
    public static function parseList(string $text, int $max = 500): array
    {
        $valid = [];
        $invalid = [];
        foreach (preg_split('/[\s,;]+/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $entry) {
            $range = self::normalizeRange($entry);
            if ($range === '') {
                $invalid[] = mb_substr($entry, 0, 64);
            } elseif (!in_array($range, $valid, true)) {
                $valid[] = $range;
            }
        }

        return ['valid' => array_slice($valid, 0, $max), 'invalid' => $invalid];
    }
}
