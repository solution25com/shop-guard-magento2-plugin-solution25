<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Cron;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cron\LogRetention;

class LogRetentionTest extends TestCase
{
    public function testDaysAreKeptBetweenSevenAndAYear(): void
    {
        self::assertSame(90, LogRetention::days(null));
        self::assertSame(90, LogRetention::days('abc'));
        self::assertSame(7, LogRetention::days('1'));
        self::assertSame(30, LogRetention::days('30'));
        self::assertSame(365, LogRetention::days(5000));
    }
}
