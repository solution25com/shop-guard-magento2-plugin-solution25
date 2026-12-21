<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Support;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Support\Quiet;

class QuietTest extends TestCase
{
    public function testReturnsTheResultWithoutRaisingItsWarning(): void
    {
        $previous = set_error_handler(static function (int $level, string $message): bool {
            throw new \ErrorException($message, 0, $level);
        });
        try {
            $this->assertFalse(Quiet::call(static fn () => preg_match('/(unclosed/', 'text')));
            $this->assertFalse(Quiet::call(static fn () => file_get_contents('/nonexistent/guard25-' . uniqid())));
            $this->assertSame(1, Quiet::call(static fn () => preg_match('/x/', 'x')));
        } finally {
            restore_error_handler();
        }
        $this->assertNotSame('quiet', $previous);
    }

    public function testRestoresTheOuterErrorHandler(): void
    {
        $seen = [];
        set_error_handler(static function (int $level, string $message) use (&$seen): bool {
            $seen[] = $message;

            return true;
        });
        try {
            Quiet::call(static fn () => preg_match('/(unclosed/', 'text'));
            $this->assertSame([], $seen, 'the warning inside Quiet::call reached the outer handler');
            trigger_error('after', E_USER_WARNING);
            $this->assertSame(['after'], $seen, 'the outer handler was not active again');
        } finally {
            restore_error_handler();
        }
    }

    public function testRestoresTheHandlerWhenTheCallThrows(): void
    {
        $seen = [];
        set_error_handler(static function (int $level, string $message) use (&$seen): bool {
            $seen[] = $message;

            return true;
        });
        try {
            try {
                Quiet::call(static function (): never {
                    throw new \RuntimeException('boom');
                });
            } catch (\RuntimeException) {
                // expected
            }
            trigger_error('after', E_USER_WARNING);
            $this->assertSame(['after'], $seen);
        } finally {
            restore_error_handler();
        }
    }
}
