<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Authorization\Model\Role;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Solution25\Guard25\Audit\AccessChanges;

class RoleSaveAfter implements ObserverInterface
{
    public function __construct(private readonly AccessChanges $audit)
    {
    }

    public function execute(Observer $observer): void
    {
        $role = $observer->getEvent()->getData('object');
        if ($role instanceof Role) {
            try {
                $this->audit->roleSaved($role);
            } catch (\Throwable) {
                return;
            }
        }
    }
}
