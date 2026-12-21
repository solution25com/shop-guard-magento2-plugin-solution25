<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Cloud;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\Cloud;

class NormalizeKeyTest extends TestCase
{
    public function testFormatsKey(): void
    {
        $expected = 'S25-MG-ABCDEF-123456-GHJKMN-789012';

        self::assertSame($expected, Cloud::normalizeKey('S25-MG-ABCDEF-123456-GHJKMN-789012'));
        self::assertSame($expected, Cloud::normalizeKey(' s25mg abcdef 123456 ghjkmn 789012 '));
    }

    public function testFixesLookalikeCharacters(): void
    {
        self::assertSame('S25-MG-100000-123456-GHJKMN-789012', Cloud::normalizeKey('S25-MG-IOOOOO-123456-GHJKMN-789012'));
    }

    public function testRefusesKeysOfOtherPlatforms(): void
    {
        foreach (['S25-SW-ABCDEF-123456-GHJKMN-789012', 'S25-WP-ABCDEF-123456-GHJKMN-789012', 'S25-SG-ABCDEF-123456-GHJKMN-789012'] as $key) {
            self::assertNull(Cloud::normalizeKey($key), $key);
        }
    }

    public function testRefusesOtherInput(): void
    {
        foreach (['', 'S25-MG-ABC', 'X25-MG-ABCDEF-123456-GHJKMN-789012', 'S25-MG-ABCDEF-123456-GHJKMN-7890123', 'S25-MG-ABCDEF-123456-GHJKMN-78901!'] as $key) {
            self::assertNull(Cloud::normalizeKey($key), $key);
        }
    }
}
