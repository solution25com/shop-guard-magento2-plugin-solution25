<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cron;

use Solution25\Guard25\Audit\CodeChanges;

/**
 * Every 5 minutes: modules switched on or off, Composer packages installed, updated or removed.
 */
class CodeChangeCheck
{
    public function __construct(private readonly CodeChanges $changes)
    {
    }

    public function execute(): void
    {
        $this->changes->check();
    }
}
