<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Firewall;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Firewall\IpReputation;

class IpReputationTest extends TestCase
{
    public function testListEntriesAreCheckedAndNormalized(): void
    {
        $this->assertSame(
            ['185.220.101.0/24', '2a0b:f4c2::/32', '45.155.205.7'],
            IpReputation::cleanEntries([
                '45.155.205.7', '45.155.205.7', '185.220.101.0/24', '2a0b:f4c2::/32',
                '10.0.0.0/8', '192.168.1.5', '127.0.0.1', '100.64.1.1', 'fe80::1',
                '2.0.0.0/4', '2a00::/12', 'not-an-ip', 42, str_repeat('1', 70),
            ])
        );
        $this->assertSame(['45.155.205.7'], IpReputation::cleanEntries(['45.155.205.7/32']));
    }

    public function testReportedNetwork(): void
    {
        $this->assertSame('45.155.205.7', IpReputation::network('45.155.205.7'));
        $this->assertSame('2a0b:f4c2:1:2::/64', IpReputation::network('2a0b:f4c2:1:2:aaaa:bbbb:cccc:dddd'));
    }

    public function testPrivateAndReservedAddressesAreNeverPublic(): void
    {
        $this->assertTrue(IpReputation::isPublic('45.155.205.7'));
        foreach (['10.1.2.3', '172.16.0.1', '192.168.0.1', '127.0.0.1', '100.64.0.1', '198.18.0.1', 'fc00::1', 'fe80::1', '::1'] as $ip) {
            $this->assertFalse(IpReputation::isPublic($ip), $ip);
        }
    }
}
