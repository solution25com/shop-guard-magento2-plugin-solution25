<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Scan;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Scan\Vulnerabilities;

class VulnerabilitiesTest extends TestCase
{
    public function testFixedVersionIsTheUpperBoundOfTheMatchingRange(): void
    {
        $this->assertSame('2.11.4', Vulnerabilities::fixedIn('2.10.2', '>=2.9.6,<2.11.4'));
        $this->assertSame('2.11.3', Vulnerabilities::fixedIn('2.10.2', '>=2.2.23,<2.2.33||>=2.7.0,<2.11.3'));
        $this->assertSame('2.4.7-p4', Vulnerabilities::fixedIn('2.4.7-p3', '>=2.4.7,<2.4.7-p4|>=2.4.6,<2.4.6-p9'));
        $this->assertSame('', Vulnerabilities::fixedIn('2.4.1', '<=3.6.0'), 'no upper bound: no fix yet');
        $this->assertSame('', Vulnerabilities::fixedIn('1.0', 'garbage'));
    }

    public function testAdvisoryKeepsVersionRangesWhole(): void
    {
        $item = Vulnerabilities::readAdvisory([
            'package' => 'Composer/Composer',
            'advisoryId' => 'PKSA-1',
            'title' => 'Command injection in versions <2.11.4',
            'severity' => 'HIGH',
            'cve' => 'CVE-2026-1',
            'link' => 'javascript:alert(1)',
            'affectedVersions' => '>=2.9.6,<2.11.4',
        ], ['composer/composer' => '2.10.2']);
        $this->assertNotNull($item);
        $this->assertSame('>=2.9.6,<2.11.4', $item['affects']);
        $this->assertSame('2.11.4', $item['fixed_in']);
        $this->assertSame('Command injection in versions <2.11.4', $item['title']);
        $this->assertSame('high', $item['severity']);
        $this->assertSame('', $item['link'], 'only https links');
        $this->assertSame('composer/composer|PKSA-1', $item['key']);
        $this->assertNull(Vulnerabilities::readAdvisory(['package' => 'other/pkg'], ['composer/composer' => '2.10.2']));
    }

    public function testInventoryNormalisation(): void
    {
        $items = Vulnerabilities::normalize([
            ['name' => 'Magento/Framework', 'version' => '103.0.9'],
            ['name' => 'symfony/console', 'version' => 'v6.4.1'],
            ['name' => 'acme/dev-thing', 'version' => 'dev-main'],
            ['name' => 'no-vendor', 'version' => '1.0'],
            ['name' => 'acme/spaces', 'version' => '1 0'],
            'not an array',
        ]);
        $this->assertSame(['magento/framework' => '103.0.9', 'symfony/console' => '6.4.1'], $items);
    }
}
