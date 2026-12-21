<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;

/**
 * Fallback when cron does not run: opening a guard25 screen checks in once the hourly check is two hours late.
 */
class OverdueCheckIn implements ObserverInterface
{
    private const OVERDUE_SECONDS = 2 * Cloud::CHECK_IN_SECONDS;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services
    ) {
    }

    public function execute(Observer $observer): void
    {
        try {
            if ($this->cloud->checkInDue(self::OVERDUE_SECONDS)) {
                $this->cloud->checkIn();
                if ($this->cloud->isLicensed()) {
                    $this->services->refreshStatus();
                }
            }
        } catch (\Throwable) {
            return;
        }
    }
}
