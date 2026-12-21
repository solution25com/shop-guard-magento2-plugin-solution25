<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cron;

use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;

/**
 * Hourly license check-in, then the status of the guard25 cloud services.
 */
class LicenseCheck
{
    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services
    ) {
    }

    public function execute(): void
    {
        if (!$this->cloud->isConnected()) {
            return;
        }
        if ($this->cloud->checkInDue(Cloud::CHECK_IN_SECONDS - 300)) {
            $this->cloud->checkIn();
        }
        if ($this->cloud->isLicensed()) {
            $this->services->refreshStatus();
        }
    }
}
