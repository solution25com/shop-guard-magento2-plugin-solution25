<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Config\Model\Config;
use Solution25\Guard25\ConfigLock\ConfigLock;
use Solution25\Guard25\ConfigLock\LockedException;

/**
 * Logs a change the configuration lock refused, once Magento has rolled the save back.
 */
class ConfigSavePlugin
{
    public function __construct(private readonly ConfigLock $lock)
    {
    }

    public function aroundSave(Config $subject, callable $proceed): Config
    {
        try {
            return $proceed();
        } catch (LockedException $exception) {
            $this->lock->refused(
                (string) __('change the Magento setting %1', $exception->path()),
                ['setting' => $exception->path(), 'scope' => $exception->scope()]
            );
            throw $exception;
        }
    }
}
