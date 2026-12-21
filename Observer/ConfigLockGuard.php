<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Solution25\Guard25\ConfigLock\ConfigLock;
use Solution25\Guard25\ConfigLock\LockedException;

/**
 * config_data_save_before / config_data_delete_before: stops a change of a locked setting from the browser.
 */
class ConfigLockGuard implements ObserverInterface
{
    public function __construct(private readonly ConfigLock $lock)
    {
    }

    public function execute(Observer $observer): void
    {
        $value = $observer->getEvent()->getData('config_data');
        if (!$value instanceof Value) {
            return;
        }
        $path = (string) $value->getPath();
        if (!ConfigLock::protects($path)) {
            return;
        }
        $deleting = $observer->getEvent()->getName() === 'config_data_delete_before';
        if (!$deleting && !$value->isValueChanged()) {
            return;
        }
        if ($this->lock->applies()) {
            throw new LockedException($path, (string) $value->getScope() . ($value->getScopeId() ? ':' . $value->getScopeId() : ''));
        }
    }
}
