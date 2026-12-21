<?php

declare(strict_types=1);

namespace Solution25\Guard25\ConfigLock;

use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Phrase;

/**
 * A locked setting was about to be saved. Thrown inside Magento's save transaction (which rolls back);
 * ConfigSavePlugin logs the refusal after the rollback, so the log entry stays.
 */
class LockedException extends LocalizedException
{
    public function __construct(private readonly string $path, private readonly string $scope)
    {
        parent::__construct(new Phrase(ConfigLock::message()));
    }

    public function path(): string
    {
        return $this->path;
    }

    public function scope(): string
    {
        return $this->scope;
    }
}
