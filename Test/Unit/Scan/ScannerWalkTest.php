<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Scan;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Scan\Scanner;

/**
 * The file walk resumes after a cursor path, so a scan can stop and continue in the next request.
 */
class ScannerWalkTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/g25walk' . bin2hex(random_bytes(4)) . '/';
        foreach (['a.php', 'b/c.php', 'b/d/e.js', 'b/f.txt', 'c/g.php', 'generated/x.php', 'var/y.php',
            'vendor/acme/lib/src/Z.php', 'vendor/acme/lib/tests/T.php', 'vendor/acme/lib/docs/D.md', 'node_modules/n.js'] as $file) {
            $dir = dirname($this->root . $file);
            if (!is_dir($dir)) {
                mkdir($dir, 0777, true);
            }
            file_put_contents($this->root . $file, 'x');
        }
        if (!is_dir($this->root . 'b/d')) {
            mkdir($this->root . 'b/d', 0777, true);
        }
        symlink($this->root . 'c', $this->root . 'b/link');
    }

    protected function tearDown(): void
    {
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $item) {
            $path = $item->getPathname();
            if (!str_starts_with($path, $this->root)) {
                continue;
            }
            $item->isDir() && !$item->isLink() ? rmdir($path) : unlink($path);
        }
        rmdir($this->root);
    }

    /**
     * @return list<string>
     */
    private function walk(string $cursor = ''): array
    {
        $scanner = (new \ReflectionClass(Scanner::class))->newInstanceWithoutConstructor();
        $method = new \ReflectionMethod(Scanner::class, 'walk');

        return iterator_to_array($method->invoke($scanner, $this->root, '', $cursor === '' ? [] : explode('/', $cursor)), false);
    }

    public function testWalksInOrderAndSkipsGeneratedFoldersLinksAndVendorTests(): void
    {
        $this->assertSame(['a.php', 'b/c.php', 'b/d/e.js', 'b/f.txt', 'c/g.php', 'vendor/acme/lib/src/Z.php'], $this->walk());
    }

    public function testResumesAfterTheCursor(): void
    {
        $all = $this->walk();
        foreach ($all as $index => $cursor) {
            $this->assertSame(array_slice($all, $index + 1), $this->walk($cursor), 'after ' . $cursor);
        }
    }

    public function testCursorThatNoLongerExistsResumesAtTheNextPath(): void
    {
        $this->assertSame(['b/f.txt', 'c/g.php', 'vendor/acme/lib/src/Z.php'], $this->walk('b/d/gone.js'));
    }
}
