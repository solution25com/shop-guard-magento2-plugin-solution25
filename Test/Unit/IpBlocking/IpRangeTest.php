<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\IpBlocking;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\IpBlocking\IpRange;

/**
 * The cases run in a loop instead of through a data provider, so the test runs the same on PHPUnit 9
 * (Magento 2.4.6) and PHPUnit 12 (Magento 2.4.9): they declare data providers differently.
 */
class IpRangeTest extends TestCase
{
    public static function normalizeCases(): array
    {
        return [
            'ipv4' => ['203.0.113.7', '203.0.113.7'],
            'spaces' => [' 203.0.113.7 ', '203.0.113.7'],
            'ipv6 compressed' => ['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
            'ipv4-mapped ipv6' => ['::ffff:198.51.100.4', '198.51.100.4'],
            'invalid' => ['999.1.1.1', ''],
            'hostname' => ['example.com', ''],
            'empty' => ['', ''],
        ];
    }

    public function testNormalize(): void
    {
        foreach (self::normalizeCases() as $case => [$input, $expected]) {
            self::assertSame($expected, IpRange::normalize($input), $case);
        }
    }

    public static function rangeCases(): array
    {
        return [
            ['203.0.113.7', '203.0.113.0/24', true],
            ['203.0.114.7', '203.0.113.0/24', false],
            ['203.0.113.7', '203.0.113.7', true],
            ['10.1.2.3', '10.0.0.0/8', true],
            ['11.1.2.3', '10.0.0.0/8', false],
            ['192.168.1.130', '192.168.1.128/25', true],
            ['192.168.1.127', '192.168.1.128/25', false],
            ['1.2.3.4', '0.0.0.0/0', true],
            ['2001:db8::5', '2001:db8::/32', true],
            ['2001:db9::5', '2001:db8::/32', false],
            ['2001:db8::5', '203.0.113.0/24', false],
            ['203.0.113.7', '203.0.113.0/33', false],
            ['::ffff:203.0.113.7', '203.0.113.0/24', true],
        ];
    }

    public function testInRange(): void
    {
        foreach (self::rangeCases() as [$ip, $range, $expected]) {
            self::assertSame($expected, IpRange::inRange($ip, $range), $ip . ' in ' . $range);
        }
    }

    public function testParseListKeepsValidUniqueEntries(): void
    {
        $result = IpRange::parseList("203.0.113.0/24\n203.0.113.0/24, 2001:db8::/32;bogus\n10.0.0.1/40");

        self::assertSame(['203.0.113.0/24', '2001:db8::/32'], $result['valid']);
        self::assertSame(['bogus', '10.0.0.1/40'], $result['invalid']);
    }
}
