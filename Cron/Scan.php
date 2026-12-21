<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cron;

use Solution25\Guard25\IpBlocking\Settings;
use Solution25\Guard25\Scan\Scanner;
use Solution25\Guard25\Scan\Vulnerabilities;

/**
 * Every 5 minutes: continues a running scan, starts the daily full and hourly quick scan, and checks known
 * vulnerabilities once a day even when no scan runs.
 */
class Scan
{
    public function __construct(
        private readonly Scanner $scanner,
        private readonly Vulnerabilities $vulnerabilities,
        private readonly Settings $settings
    ) {
    }

    public function execute(): void
    {
        $this->scanner->scheduled($this->settings->scanAutomatically(), 50);
        if ($this->scanner->job() === null && $this->vulnerabilities->state()['checked_at'] < time() - 86400) {
            $this->vulnerabilities->check();
        }
    }
}
