<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\User\Model\User;
use Solution25\Guard25\Audit\AdminUsers;

class AdminUserDeleteAfter implements ObserverInterface
{
    public function __construct(private readonly AdminUsers $audit)
    {
    }

    public function execute(Observer $observer): void
    {
        $user = $observer->getEvent()->getData('object');
        if ($user instanceof User) {
            try {
                $this->audit->afterDelete($user);
            } catch (\Throwable) {
                return;
            }
        }
    }
}
