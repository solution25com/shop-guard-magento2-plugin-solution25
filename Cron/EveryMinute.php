<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cron;

use Psr\Log\LoggerInterface;
use Solution25\Guard25\Cloud\OffsiteLog;
use Solution25\Guard25\Notifications\Alerts;

/**
 * Every minute: sends queued email alerts and copies new activity log events off-site.
 * Both return at once when there is nothing to do.
 */
class EveryMinute
{
    public function __construct(
        private readonly Alerts $alerts,
        private readonly OffsiteLog $offsiteLog,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(): void
    {
        foreach (['alerts' => fn () => $this->alerts->send(), 'offsite_log' => fn () => $this->offsiteLog->upload()] as $step => $run) {
            try {
                $run();
            } catch (\Throwable $exception) {
                $this->logger->warning('guard25: ' . $step . ' failed', ['exception' => $exception->getMessage()]);
            }
        }
    }
}
