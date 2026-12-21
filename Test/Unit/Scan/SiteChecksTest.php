<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Scan;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use Magento\Framework\Module\Manager;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Scan\CloudFileScan;
use Solution25\Guard25\Scan\CloudSiteScan;
use Solution25\Guard25\Scan\FindingTexts;
use Solution25\Guard25\Scan\SiteChecks;
use Solution25\Guard25\TwoFactor\Status;

class SiteChecksTest extends TestCase
{
    private string $root = '';

    protected function tearDown(): void
    {
        foreach (['/pub/media/dump.sql', '/pub/info.php'] as $file) {
            if ($this->root !== '' && is_file($this->root . $file)) {
                unlink($this->root . $file);
            }
        }
        foreach (['/pub/.git', '/pub/media', '/pub', ''] as $dir) {
            if ($this->root !== '' && is_dir($this->root . $dir)) {
                rmdir($this->root . $dir);
            }
        }
    }

    private function checks(CloudSiteScan $siteScan, ?CloudFileScan $fileScan = null): SiteChecks
    {
        $store = $this->createStub(\Magento\Store\Model\Store::class);
        $store->method('getBaseUrl')->willReturn('https://shop.example.com/');
        $stores = $this->createStub(StoreManagerInterface::class);
        $stores->method('getStores')->willReturn([$store]);
        $this->root = sys_get_temp_dir() . '/g25-site-' . bin2hex(random_bytes(4));
        mkdir($this->root . '/pub/media', 0777, true);
        touch($this->root . '/pub/info.php');
        mkdir($this->root . '/pub/.git');
        touch($this->root . '/pub/media/dump.sql');
        $directories = $this->createStub(DirectoryList::class);
        $directories->method('getRoot')->willReturn($this->root);

        return new SiteChecks(
            $this->createStub(ResourceConnection::class),
            $this->createStub(ScopeConfigInterface::class),
            $this->createStub(DeploymentConfig::class),
            $this->createStub(State::class),
            $stores,
            $directories,
            $this->createStub(Manager::class),
            $this->createStub(Status::class),
            $fileScan ?? $this->createStub(CloudFileScan::class),
            $siteScan,
            new FindingTexts()
        );
    }

    public function testPublicFilesSendNamesAndShowTheCloudFindings(): void
    {
        $siteScan = $this->createMock(CloudSiteScan::class);
        $siteScan->expects($this->once())->method('scan')
            ->with($this->callback(function (array $facts): bool {
                $paths = array_column($facts['publicEntries'], 'type', 'path');
                $this->assertSame('file', $paths['pub/info.php'] ?? null);
                $this->assertSame('dir', $paths['pub/.git'] ?? null);
                $this->assertSame('file', $paths['pub/media/dump.sql'] ?? null);
                $this->assertSame(['publicEntries'], array_keys($facts), 'only names are sent');

                return true;
            }))
            ->willReturn([
                ['check' => 'public_files', 'key' => 'public:pub/info.php', 'id' => 'public_files.php_info', 'severity' => 'high', 'item' => 'pub/info.php', 'itemType' => 'file', 'params' => ['place' => 'pub']],
                ['check' => 'public_files', 'key' => 'x', 'id' => 'public_files.from_a_newer_version', 'severity' => 'low', 'item' => 'x', 'itemType' => 'file', 'params' => []],
            ]);
        $checks = $this->checks($siteScan);
        $found = $checks->publicFiles();

        $this->assertNull($checks->error());
        $this->assertSame(['public_files', 'public:pub/info.php', 'high'], array_slice($found[0], 0, 3));
        $this->assertSame('PHP information or test page in pub/', $found[0][3]);
        $this->assertSame(['pub/info.php', 'file'], array_slice($found[0], 5));
        $this->assertStringContainsString('public_files.from_a_newer_version', $found[1][3], 'an unknown ID still shows up');
    }

    public function testInjectedContentGetsTheWorstMalwareHitOfTheCloud(): void
    {
        $fileScan = $this->createMock(CloudFileScan::class);
        $fileScan->expects($this->once())->method('scan')
            ->with($this->callback(function (array $files): bool {
                $this->assertSame(['content/block-12.js', 'content/page-3.js'], array_keys($files));
                $this->assertTrue($files['content/block-12.js']['unknownJs']);

                return true;
            }))
            ->willReturn([
                'findings' => [
                    'content/block-12.js' => [
                        ['id' => 'signature', 'severity' => 'medium', 'name' => 'Obfuscated loader'],
                        ['id' => 'signature', 'severity' => 'critical', 'name' => 'Card skimmer'],
                        ['id' => 'other', 'severity' => 'critical', 'name' => 'Not a signature'],
                    ],
                    'content/unknown.js' => [['id' => 'signature', 'severity' => 'critical', 'name' => 'x']],
                ],
                'official' => [],
                'coverage' => [],
            ]);
        $checks = $this->checks($this->createStub(CloudSiteScan::class), $fileScan);
        $method = new \ReflectionMethod(SiteChecks::class, 'cloudContentIssues');
        $issues = $method->invoke($checks, [
            'block:12' => ['CMS block "Footer"', 'footer', '<script>evil()</script>'],
            'page:3' => ['CMS page "Home"', 'home', '<script>fine()</script>'],
        ]);

        $this->assertSame(['block:12' => ['critical', 'Card skimmer']], $issues);
    }

    public function testCloudErrorsReturnNoFindingsAndSayWhy(): void
    {
        $siteScan = $this->createStub(CloudSiteScan::class);
        $siteScan->method('scan')->willReturn('guard25 cloud answered with an error: x');
        $checks = $this->checks($siteScan);

        $this->assertSame([], $checks->publicFiles());
        $this->assertSame('guard25 cloud answered with an error: x', $checks->error());
    }

    public function testTagsKeepScriptsIframesMetaAndHandlersInOrder(): void
    {
        $html = '<p>Hi</p><script src="https://a.invalid/x.js"></script><img src=x onerror="alert(1)">'
            . '<meta http-equiv="refresh" content="0;url=https://b.invalid"><iframe src="https://c.invalid" width="0"></iframe>'
            . '<a href="javascript:void(0)">x</a><script>var a = 1;</script>';

        $this->assertSame([
            '<script src="https://a.invalid/x.js"></script>',
            '<img src=x onerror="alert(1)">',
            '<meta http-equiv="refresh" content="0;url=https://b.invalid">',
            '<iframe src="https://c.invalid" width="0">',
            '<a href="javascript:void(0)">',
            '<script>var a = 1;</script>',
        ], SiteChecks::tags($html));
        $this->assertSame([], SiteChecks::tags('<p>Welcome</p>'));
        $this->assertCount(20, SiteChecks::tags(implode('', array_map(static fn ($i) => "<script>{$i}</script>", range(1, 30)))));
        $this->assertSame(6000, strlen(SiteChecks::tags('<script>' . str_repeat('a', 9000) . '</script>')[0]));
    }

    public function testEveryCloudFindingIdHasAText(): void
    {
        $texts = new FindingTexts();
        $ids = [
            'server.php_end_of_life', 'server.php_end_of_life_soon', 'server.developer_mode', 'server.display_errors', 'server.admin_path',
            'server.https', 'server.template_symlinks', 'server.form_key', 'server.admin_captcha', 'server.template_hints',
            'server.env_writable', 'server.env_readable', 'server.auto_prepend', 'server.cron_never', 'server.cron_stopped',
            'users.guessable_name', 'users.new_admin', 'users.unused', 'users.many_admins', 'users.two_factor_off',
            'users.two_factor_missing', 'integrations.full_access', 'integrations.new', 'public_files.vcs', 'public_files.config_copy',
            'public_files.env', 'public_files.auth_json', 'public_files.database_backup', 'public_files.site_backup',
            'public_files.php_info', 'public_files.adminer', 'public_files.log', 'content.obfuscated_script', 'content.hidden_iframe',
            'content.redirect', 'content.foreign_script',
        ];
        foreach ($ids as $id) {
            $this->assertNotNull($texts->text($id, []), $id);
        }
        $this->assertSame('Shop backup in the Magento folder', $texts->text('public_files.site_backup', ['place' => 'root'])[0] ?? null);
        $this->assertSame('Hidden iframe in the CMS block "Footer"', $texts->text('content.hidden_iframe', [], 'the CMS block "Footer"')[0] ?? null);
        $this->assertSame('PHP 8.2.1 security support ends on 2026-12-31', $texts->text('server.php_end_of_life_soon', ['version' => '8.2.1', 'until' => '2026-12-31'])[0] ?? null);
    }

    public function testPageBuilderHtmlElementsAreDecodedForTheCheck(): void
    {
        $stored = '<div data-content-type="html" data-appearance="default" data-element="main">'
            . '&lt;script src=&quot;https://evil.example/x.js&quot;&gt;&lt;/script&gt;</div>';
        $tags = SiteChecks::tags(SiteChecks::withPageBuilderHtml($stored));
        self::assertSame(['<script src="https://evil.example/x.js"></script>'], $tags);

        // Encoded text outside an HTML element is shown as text on the storefront, not run.
        $text = '<p>Write &lt;script&gt; to add a script.</p>';
        self::assertSame($text, SiteChecks::withPageBuilderHtml($text));
        self::assertSame([], SiteChecks::tags(SiteChecks::withPageBuilderHtml($text)));
    }
}
