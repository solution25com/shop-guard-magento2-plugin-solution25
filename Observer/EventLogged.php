<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Psr\Log\LoggerInterface;
use Solution25\Guard25\Cloud\OffsiteLog;
use Solution25\Guard25\Notifications\Alerts;

/**
 * A new activity log event: the off-site copy notes where it starts or stops, and email alerts queue a mail.
 * Neither may stop the request that logged the event.
 */
class EventLogged implements ObserverInterface
{
    public function __construct(
        private readonly OffsiteLog $offsiteLog,
        private readonly Alerts $alerts,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(Observer $observer): void
    {
        $event = $observer->getEvent()->getData('log_event');
        if (!is_array($event)) {
            return;
        }
        foreach (['offsite_log' => fn () => $this->offsiteLog->onEvent($event), 'alerts' => fn () => $this->alerts->onEvent($event)] as $name => $run) {
            try {
                $run();
            } catch (\Throwable $exception) {
                $this->logger->warning('guard25: ' . $name . ' failed', ['exception' => $exception->getMessage()]);
            }
        }
    }
}
