<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Authorization\Model\ResourceModel\Rules as RulesResource;
use Magento\Authorization\Model\Rules;
use Solution25\Guard25\Audit\AccessChanges;

/**
 * Logs changed permissions of admin roles and API integrations.
 */
class RulesPlugin
{
    public function __construct(private readonly AccessChanges $audit)
    {
    }

    public function beforeSaveRel(RulesResource $subject, Rules $rule): ?array
    {
        try {
            $this->audit->beforeRules((int) $rule->getRoleId());
        } catch (\Throwable) {
            return null;
        }

        return null;
    }

    public function afterSaveRel(RulesResource $subject, mixed $result, Rules $rule): mixed
    {
        try {
            $this->audit->afterRules((int) $rule->getRoleId());
        } catch (\Throwable) {
            return $result;
        }

        return $result;
    }
}
