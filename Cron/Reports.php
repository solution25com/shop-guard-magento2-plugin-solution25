<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cron;

use Psr\Log\LoggerInterface;
use Solution25\Guard25\Cloud\SecurityReports;
use Solution25\Guard25\Notifications\Alerts;

/**
 * Hourly: the day's security report figures (sent once a day), and on Monday morning the weekly email summary.
 */
class Reports
{
    public function __construct(
        private readonly SecurityReports $reports,
        private readonly Alerts $alerts,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(): void
    {
        try {
            $this->reports->sendIfDue();
        } catch (\Throwable $exception) {
            $this->logger->warning('guard25: security report failed', ['exception' => $exception->getMessage()]);
        }
    }

    public function digest(): void
    {
        try {
            $this->alerts->digest();
        } catch (\Throwable $exception) {
            $this->logger->warning('guard25: weekly summary failed', ['exception' => $exception->getMessage()]);
        }
    }
}
