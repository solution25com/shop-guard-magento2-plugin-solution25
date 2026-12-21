<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Scan;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Scan\ThreatCheck;

class ThreatCheckTest extends TestCase
{
    public function testOnlyValidHashesAreSentInBatchesAndVerdictsAreRead(): void
    {
        $hashes = [];
        for ($i = 0; $i < 60; $i++) {
            $hashes[] = hash('sha256', (string) $i);
        }
        $hashes[] = 'not-a-hash';
        $hashes[] = strtoupper($hashes[0]);
        $sent = [];
        $services = $this->createMock(Services::class);
        $services->method('call')->willReturnCallback(function (?string $feature, string $path, array $body) use (&$sent, $hashes): array {
            $this->assertSame('cloud_check', $feature);
            $this->assertSame('/v1/threat-check', $path);
            $sent[] = $body['hashes'];

            return ['status' => 200, 'body' => ['results' => [
                $hashes[0] => ['verdict' => 'malicious', 'malicious' => 12],
                $hashes[1] => ['verdict' => 'clean', 'malicious' => 0],
                'bad' => ['verdict' => 'malicious'],
            ]]];
        });
        $services->expects($this->exactly(2))->method('succeeded');
        $results = (new ThreatCheck($services))->check($hashes);
        $this->assertCount(2, $sent);
        $this->assertCount(50, $sent[0]);
        $this->assertCount(10, $sent[1]);
        $this->assertSame(['verdict' => 'malicious', 'malicious' => 12], $results[$hashes[0]]);
        $this->assertSame('clean', $results[$hashes[1]]['verdict']);
        $this->assertArrayNotHasKey('bad', $results);
    }

    public function testErrorsAreMessages(): void
    {
        $skipped = $this->createStub(Services::class);
        $skipped->method('call')->willReturn(['status' => -1, 'body' => []]);
        $this->assertIsString((new ThreatCheck($skipped))->check([hash('sha256', 'a')]));

        $failing = $this->createMock(Services::class);
        $failing->method('call')->willReturn(['status' => 503, 'body' => []]);
        $failing->expects($this->once())->method('failed');
        $this->assertIsString((new ThreatCheck($failing))->check([hash('sha256', 'a')]));

        $this->assertSame([], (new ThreatCheck($skipped))->check(['nope']));
    }
}
