<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Scan;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Scan\CloudFileScan;

class CloudFileScanTest extends TestCase
{
    /**
     * @return array{size: int, sha256: string}
     */
    private static function file(string $content): array
    {
        return ['size' => strlen($content), 'sha256' => hash('sha256', $content)];
    }

    public function testFingerprintsFirstThenContentOnlyWhenAsked(): void
    {
        $contents = ['app/a.php' => '<?php // a', 'app/b.php' => '<?php // b', 'pub/media/x.php' => 'x'];
        $files = array_map(self::file(...), $contents);
        $files['pub/media/x.php']['inBase'] = false;
        $files['app/b.php']['unknownJs'] = true;
        $sent = [];
        $services = $this->createMock(Services::class);
        $services->method('call')->willReturnCallback(function (?string $feature, string $path, array $body) use (&$sent): array {
            $this->assertSame('malware_scan', $feature);
            $this->assertSame('/v1/mg/scan/files', $path);
            $sent[] = $body['files'];
            if (count($sent) === 1) {
                return ['status' => 200, 'body' => ['files' => [
                    ['path' => 'app/a.php', 'needContent' => true, 'findings' => []],
                    ['path' => 'app/b.php', 'needContent' => false, 'findings' => []],
                    ['path' => 'pub/media/x.php', 'needContent' => false, 'findings' => [['id' => 'location.media_php', 'severity' => 'critical']]],
                    ['path' => 'not/asked.php', 'needContent' => true, 'findings' => []],
                ]]];
            }

            return ['status' => 200, 'body' => ['files' => [
                ['path' => 'app/a.php', 'needContent' => false, 'findings' => [
                    ['id' => 'signature', 'severity' => 'critical', 'rule' => 'rule_one', 'name' => 'Executes code sent in the request', 'excerpt' => 'excerpt of the match'],
                    ['id' => 'signature', 'severity' => 'nonsense'],
                ]],
            ]]];
        });
        $services->expects($this->exactly(2))->method('succeeded');
        $read = [];
        $result = (new CloudFileScan($services))->scan($files, static function (string $path) use (&$read, $contents): ?string {
            $read[] = $path;

            return $contents[$path] ?? null;
        });

        $this->assertSame(['app/a.php'], $read, 'only the file guard25 cloud asked for is read, never one it was not sent');
        $this->assertCount(2, $sent);
        $this->assertSame(
            [['path' => 'app/a.php', 'size' => 10, 'sha256' => hash('sha256', '<?php // a')],
             ['path' => 'app/b.php', 'size' => 10, 'sha256' => hash('sha256', '<?php // b'), 'unknownJs' => true],
             ['path' => 'pub/media/x.php', 'size' => 1, 'sha256' => hash('sha256', 'x')]],
            $sent[0],
            'no content in the first request'
        );
        $this->assertSame(base64_encode('<?php // a'), $sent[1][0]['content']);
        $this->assertIsArray($result);
        $this->assertSame('critical', $result['findings']['pub/media/x.php'][0]['severity']);
        $this->assertSame('rule_one', $result['findings']['app/a.php'][0]['rule']);
        $this->assertSame('high', $result['findings']['app/a.php'][1]['severity'], 'an unknown severity counts as high');
        $this->assertSame([], $result['findings']['app/b.php']);
        $this->assertArrayNotHasKey('release', $sent[0], 'no release, no scan reference unless given');
    }

    public function testReleaseScanAndChecksumsAreSentAndBothAnswersOfAFileAreKept(): void
    {
        $files = [
            'pub/index.php' => self::file('<?php // index') + ['inBase' => true, 'md5' => md5('<?php // index'), 'baseMd5' => md5('<?php // index')],
            'app/code/X.php' => self::file('<?php // x') + ['inBase' => false, 'md5' => '', 'baseMd5' => ''],
        ];
        $bodies = [];
        $services = $this->createStub(Services::class);
        $services->method('call')->willReturnCallback(static function (?string $feature, string $path, array $body) use (&$bodies): array {
            $bodies[] = $body;
            if (count($bodies) === 1) {
                return ['status' => 200, 'body' => ['coverage' => [['code' => 'release_unavailable', 'release' => '2.4.6-p13']], 'files' => [
                    ['path' => 'pub/index.php', 'needContent' => false, 'official' => 'same', 'findings' => []],
                    ['path' => 'app/code/X.php', 'needContent' => true, 'official' => null, 'findings' => [['id' => 'files.new', 'severity' => 'medium']]],
                ]]];
            }

            return ['status' => 200, 'body' => ['files' => [
                ['path' => 'app/code/X.php', 'needContent' => false, 'official' => null, 'findings' => [['id' => 'signature', 'severity' => 'critical', 'rule' => 'r']]],
            ]]];
        });
        $context = ['release' => '2.4.6-p13', 'scan' => ['id' => '7-1700000000', 'packages' => str_repeat('a', 64)]];
        $result = (new CloudFileScan($services))->scan($files, static fn (): string => '<?php // x', $context);

        $this->assertIsArray($result);
        $this->assertSame('2.4.6-p13', $bodies[0]['release']);
        $this->assertSame($context['scan'], $bodies[1]['scan'], 'every request of a scan names it');
        $this->assertSame(md5('<?php // index'), $bodies[0]['files'][0]['md5']);
        $this->assertSame(md5('<?php // index'), $bodies[0]['files'][0]['baseMd5']);
        $this->assertArrayNotHasKey('md5', $bodies[0]['files'][1], 'checksums only for Magento\'s own files');
        $this->assertSame(['pub/index.php' => 'same'], $result['official']);
        $this->assertSame(['release_unavailable'], $result['coverage']);
        $this->assertSame(['files.new', 'signature'], array_column($result['findings']['app/code/X.php'], 'id'), 'the listing and the content answer are both kept');

        $odd = $this->createStub(Services::class);
        $odd->method('call')->willReturnCallback(static function (?string $feature, string $path, array $body) use (&$bodies): array {
            $bodies[] = $body;

            return ['status' => 200, 'body' => ['files' => []]];
        });
        (new CloudFileScan($odd))->scan(['a.php' => self::file('a')], static fn (): ?string => null, ['release' => 'main; rm -rf']);
        $this->assertArrayNotHasKey('release', end($bodies), 'a release that is not a Magento version is not sent');
    }

    public function testContentIsSplitBelowTheRequestLimit(): void
    {
        $big = str_repeat('a', (int) (CloudFileScan::CONTENT_BYTES * 0.6));
        $files = ['a.js' => self::file($big), 'b.js' => self::file($big . 'b')];
        $requests = 0;
        $services = $this->createStub(Services::class);
        $services->method('call')->willReturnCallback(static function (?string $feature, string $path, array $body) use (&$requests): array {
            $requests++;

            return ['status' => 200, 'body' => ['files' => array_map(
                static fn (array $entry): array => ['path' => $entry['path'], 'needContent' => !isset($entry['content']), 'findings' => []],
                $body['files']
            )]];
        });
        $result = (new CloudFileScan($services))->scan($files, static fn (string $path): string => $path === 'a.js' ? $big : $big . 'b');
        $this->assertSame(3, $requests, 'fingerprints, then one request per file because both together are too large');
        $this->assertIsArray($result);
        $this->assertSame(['a.js', 'b.js'], array_keys($result['findings']));
    }

    public function testErrorsAreMessages(): void
    {
        $skipped = $this->createStub(Services::class);
        $skipped->method('call')->willReturn(['status' => -1, 'body' => []]);
        $this->assertIsString((new CloudFileScan($skipped))->scan(['a.php' => self::file('x')], static fn (): ?string => null));

        $failing = $this->createMock(Services::class);
        $failing->method('call')->willReturn(['status' => 503, 'body' => []]);
        $failing->expects($this->once())->method('failed');
        $this->assertIsString((new CloudFileScan($failing))->scan(['a.php' => self::file('x')], static fn (): ?string => null));
    }
}
