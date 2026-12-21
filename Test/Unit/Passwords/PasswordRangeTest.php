<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Passwords;

use Magento\Framework\App\CacheInterface;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Passwords\PasswordRange;

class PasswordRangeTest extends TestCase
{
    // sha1('password') = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    private const SUFFIXES = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9644130\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0";

    public function testOnlyTheHashPrefixLeavesTheShopAndAnswersAreCached(): void
    {
        $sent = [];
        $services = $this->createMock(Services::class);
        $services->method('call')->willReturnCallback(static function (?string $feature, string $path, array $body) use (&$sent): array {
            $sent[] = $body;

            return ['status' => 200, 'body' => ['prefix' => '5BAA6', 'suffixes' => self::SUFFIXES]];
        });
        $services->expects($this->once())->method('succeeded')->with('leaked_passwords');
        $store = [];
        $cache = $this->createStub(CacheInterface::class);
        $cache->method('load')->willReturnCallback(static function (string $id) use (&$store) {
            return $store[$id] ?? false;
        });
        $cache->method('save')->willReturnCallback(static function (string $data, string $id) use (&$store): bool {
            $store[$id] = $data;

            return true;
        });

        $range = new PasswordRange($services, $cache);
        $this->assertSame(9644130, $range->timesSeen('password'));
        $this->assertSame([['prefix' => '5BAA6']], $sent, 'the password and its full hash never leave the shop');
        $this->assertSame(9644130, $range->timesSeen('password'), 'second answer from memory');

        $fresh = new PasswordRange($services, $cache);
        $this->assertSame(9644130, $fresh->timesSeen('password'), 'other requests use the cached range');
        $this->assertCount(1, $sent);
        $this->assertSame(0, $fresh->timesSeen(''));
    }

    public function testNoAnswerMeansUnknownNotSafe(): void
    {
        $cache = $this->createStub(CacheInterface::class);
        $cache->method('load')->willReturn(false);

        foreach ([
            ['status' => 503, 'body' => []],
            ['status' => 200, 'body' => ['prefix' => 'AAAAA', 'suffixes' => self::SUFFIXES]],
            ['status' => 200, 'body' => ['prefix' => '5BAA6']],
        ] as $response) {
            $services = $this->createMock(Services::class);
            $services->method('call')->willReturn($response);
            $services->expects($this->once())->method('failed');
            $this->assertNull((new PasswordRange($services, $cache))->timesSeen('password'));
        }
    }
}
