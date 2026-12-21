<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Framework\Model\AbstractModel;
use Magento\Integration\Model\Integration;
use Magento\Integration\Model\ResourceModel\Integration as IntegrationResource;
use Solution25\Guard25\Audit\AccessChanges;

/**
 * Logs created, changed, activated and deleted API integrations.
 */
class IntegrationPlugin
{
    public function __construct(private readonly AccessChanges $audit)
    {
    }

    public function beforeSave(IntegrationResource $subject, AbstractModel $object): ?array
    {
        if ($object instanceof Integration) {
            try {
                $this->audit->beforeIntegration($object);
            } catch (\Throwable) {
                return null;
            }
        }

        return null;
    }

    public function afterSave(IntegrationResource $subject, mixed $result, AbstractModel $object): mixed
    {
        if ($object instanceof Integration) {
            try {
                $this->audit->afterIntegration($object);
            } catch (\Throwable) {
                return $result;
            }
        }

        return $result;
    }

    public function afterDelete(IntegrationResource $subject, mixed $result, AbstractModel $object): mixed
    {
        if ($object instanceof Integration) {
            try {
                $this->audit->integrationDeleted($object);
            } catch (\Throwable) {
                return $result;
            }
        }

        return $result;
    }
}
