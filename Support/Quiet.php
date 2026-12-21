<?php

declare(strict_types=1);

namespace Solution25\Guard25\Support;

/**
 * Runs a call whose PHP warnings are expected and handled by its return value: a file that vanished during a
 * scan, a folder that cannot be read, or a regular expression from guard25 cloud that this PHP cannot compile.
 * Only that call is affected; the previous error handler (Magento's, which turns warnings into exceptions) is
 * back as soon as it returns.
 */
class Quiet
{
    /**
     * Result of $call, with its warnings and notices ignored.
     *
     * @template T
     * @param callable(): T $call
     * @return T
     */
    public static function call(callable $call): mixed
    {
        set_error_handler(static fn (): bool => true);
        try {
            return $call();
        } finally {
            restore_error_handler();
        }
    }
}
