<?php

declare(strict_types=1);

namespace Solution25\Guard25\Audit;

use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Framework\App\ResourceConnection;
use Magento\User\Model\User;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Changes to admin accounts: created, deleted, switched on or off, email, username, role and password.
 * Differences are taken before the save and logged once it has succeeded.
 */
class AdminUsers
{
    /** @var array<int, list<array{0: string, 1: string, 2: string, 3: array<string, scalar|null>}>> */
    private array $pending = [];

    public function __construct(
        private readonly EventLog $eventLog,
        private readonly ResourceConnection $resource,
        private readonly AuthSession $authSession
    ) {
    }

    public function beforeSave(User $user): void
    {
        $name = (string) $user->getUserName();
        $events = [];
        if ($user->isObjectNew() || !$user->getId()) {
            $this->pending[spl_object_id($user)] = [];

            return;
        }

        $newRole = $user->hasData('role_id') ? (int) $user->getData('role_id') : null;
        $oldRole = $this->currentRoleId((int) $user->getId());
        if ($newRole !== null && $newRole !== 0 && $newRole !== $oldRole) {
            $events[] = [
                'role_changed',
                EventLog::HIGH,
                (string) __('Admin role of %1 changed from %2 to %3.', $name, $this->roleName($oldRole), $this->roleName($newRole)),
                ['target' => $name, 'old_value' => $this->roleName($oldRole), 'new_value' => $this->roleName($newRole)],
            ];
        }
        if ($user->getData('password') !== null && $user->dataHasChangedFor('password')) {
            $actor = $this->actorId();
            $self = $actor === null || $actor === (int) $user->getId();
            $events[] = [
                'password_changed',
                EventLog::MEDIUM,
                $self
                    ? (string) __('Password of %1 changed.', $name)
                    : (string) __('Password of %1 changed by another administrator.', $name),
                ['target' => $name],
            ];
        }
        if ($user->hasData('is_active') && (int) $user->getData('is_active') !== (int) $user->getOrigData('is_active')) {
            $active = (int) $user->getData('is_active') === 1;
            $events[] = [
                'admin_changed',
                $active ? EventLog::HIGH : EventLog::MEDIUM,
                $active ? (string) __('Administrator %1 switched on.', $name) : (string) __('Administrator %1 switched off.', $name),
                ['target' => $name, 'old_value' => $active ? 'inactive' : 'active', 'new_value' => $active ? 'active' : 'inactive'],
            ];
        }
        foreach (['email' => __('email address'), 'username' => __('username')] as $field => $label) {
            if ($user->hasData($field) && (string) $user->getData($field) !== (string) $user->getOrigData($field)) {
                $events[] = [
                    'admin_changed',
                    EventLog::MEDIUM,
                    (string) __('The %1 of administrator %2 changed from "%3" to "%4".', $label, $name, (string) $user->getOrigData($field), (string) $user->getData($field)),
                    ['target' => $name, 'setting' => $field, 'old_value' => (string) $user->getOrigData($field), 'new_value' => (string) $user->getData($field)],
                ];
            }
        }
        $this->pending[spl_object_id($user)] = $events;
    }

    public function afterSave(User $user): void
    {
        $key = spl_object_id($user);
        if (!array_key_exists($key, $this->pending)) {
            return;
        }
        $events = $this->pending[$key];
        unset($this->pending[$key]);
        if ($user->isObjectNew() || $events === [] && $user->getOrigData('user_id') === null) {
            $name = (string) $user->getUserName();
            $role = $this->roleName($this->currentRoleId((int) $user->getId()));
            $events = [[
                'admin_created',
                EventLog::HIGH,
                (string) __('Administrator %1 created with role %2.', $name, $role),
                ['target' => $name, 'role' => $role],
            ]];
        }
        foreach ($events as [$type, $severity, $message, $context]) {
            $this->eventLog->log($type, $severity, $message, $context);
        }
    }

    public function afterDelete(User $user): void
    {
        $name = (string) $user->getUserName();
        $this->eventLog->log(
            'admin_deleted',
            EventLog::HIGH,
            (string) __('Administrator %1 deleted.', $name),
            ['target' => $name]
        );
    }

    private function currentRoleId(int $userId): ?int
    {
        if ($userId === 0) {
            return null;
        }
        $connection = $this->resource->getConnection();
        $parent = $connection->fetchOne(
            $connection->select()
                ->from($this->resource->getTableName('authorization_role'), ['parent_id'])
                ->where('user_id = ?', $userId)
                ->where('user_type = ?', \Magento\Authorization\Model\UserContextInterface::USER_TYPE_ADMIN)
                ->where('role_type = ?', \Magento\Authorization\Model\Acl\Role\User::ROLE_TYPE)
                ->limit(1)
        );

        return $parent === false ? null : (int) $parent;
    }

    private function roleName(?int $roleId): string
    {
        if ($roleId === null || $roleId === 0) {
            return (string) __('none');
        }
        $connection = $this->resource->getConnection();
        $name = $connection->fetchOne(
            $connection->select()
                ->from($this->resource->getTableName('authorization_role'), ['role_name'])
                ->where('role_id = ?', $roleId)
        );

        return $name === false ? '#' . $roleId : (string) $name;
    }

    private function actorId(): ?int
    {
        try {
            $user = $this->authSession->getUser();
        } catch (\Throwable) {
            return null;
        }

        return $user !== null && $user->getId() ? (int) $user->getId() : null;
    }
}
