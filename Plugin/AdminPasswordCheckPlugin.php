<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Framework\Model\AbstractModel;
use Magento\User\Model\ResourceModel\User as UserResource;
use Magento\User\Model\User;
use Solution25\Guard25\Passwords\LeakedPasswords;

/**
 * Refuses a leaked new admin password (account settings, user edit, admin:user:create) before Magento
 * hashes it.
 */
class AdminPasswordCheckPlugin
{
    public function __construct(private readonly LeakedPasswords $leaked)
    {
    }

    /**
     * Runs before the resource model opens its transaction, so the log entry of a refusal is kept.
     */
    public function beforeSave(UserResource $subject, AbstractModel $object): ?array
    {
        if (!$object instanceof User) {
            return null;
        }
        $password = (string) $object->getPassword();
        $changes = $object->isObjectNew() || !$object->getId() || ($object->hasData('password') && $object->dataHasChangedFor('password'));
        // Magento's own rehash after login (force_new_password) re-saves the same password.
        if (!$changes || $password === '' || $object->getForceNewPassword()) {
            return null;
        }
        $this->leaked->assertNotLeaked($password, LeakedPasswords::ADMIN, 'admin_password', $object->getId() ? (int) $object->getId() : null);
        $object->setData(AdminPasswordPlugin::CHANGED, true);

        return null;
    }
}
