<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Solution25\Guard25\Audit\ConfigChanges;

class ConfigDeleteAfter implements ObserverInterface
{
    public function __construct(private readonly ConfigChanges $audit)
    {
    }

    public function execute(Observer $observer): void
    {
        $value = $observer->getEvent()->getData('config_data');
        if ($value instanceof Value) {
            try {
                $this->audit->afterDelete($value);
            } catch (\Throwable) {
                return;
            }
        }
    }
}
