<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\User\Model\User;
use Solution25\Guard25\Audit\AdminLogin;

class AdminLoginSuccess implements ObserverInterface
{
    public function __construct(private readonly AdminLogin $audit)
    {
    }

    public function execute(Observer $observer): void
    {
        $user = $observer->getEvent()->getData('user');
        if ($user instanceof User) {
            $this->audit->succeeded($user);
        }
    }
}
