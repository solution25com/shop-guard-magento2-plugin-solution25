<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Psr\Log\LoggerInterface;
use Solution25\Guard25\Firewall\EarlyFirewall;

/**
 * Rewrites the config of the firewall before Magento when blocks, the IP reputation list or the
 * IP settings change.
 */
class FirewallRefresh implements ObserverInterface
{
    public function __construct(
        private readonly EarlyFirewall $firewall,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(Observer $observer): void
    {
        try {
            $this->firewall->refresh();
        } catch (\Throwable $exception) {
            $this->logger->warning('guard25: firewall refresh failed', ['exception' => $exception->getMessage()]);
        }
    }
}
