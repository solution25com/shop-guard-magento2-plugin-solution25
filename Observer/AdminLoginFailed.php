<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Solution25\Guard25\Audit\AdminLogin;

class AdminLoginFailed implements ObserverInterface
{
    public function __construct(private readonly AdminLogin $audit)
    {
    }

    public function execute(Observer $observer): void
    {
        $this->audit->failed((string) $observer->getEvent()->getData('user_name'));
    }
}
