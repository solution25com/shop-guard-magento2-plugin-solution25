<?php

declare(strict_types=1);

namespace Solution25\Guard25\Audit;

use Magento\Authorization\Model\Acl\Role\Group;
use Magento\Authorization\Model\Role;
use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Integration\Model\Integration;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Who can do what: admin roles, their permissions, API integrations and admin API tokens.
 */
class AccessChanges
{
    private const ALL = 'Magento_Backend::all';
    private const INTEGRATION_FIELDS = ['name', 'status', 'email', 'endpoint', 'identity_link_url'];

    /** @var array<int, list<string>> */
    private array $rulesBefore = [];

    /** @var array<int, array<string, mixed>|null> */
    private array $integrationsBefore = [];

    public function __construct(
        private readonly EventLog $eventLog,
        private readonly ResourceConnection $resource
    ) {
    }

    public function roleSaved(Role $role): void
    {
        if ($role->getRoleType() !== Group::ROLE_TYPE) {
            return;
        }
        $name = (string) $role->getRoleName();
        $old = (string) $role->getOrigData('role_name');
        if ($role->getOrigData('role_id') === null) {
            $this->eventLog->log('role_saved', EventLog::MEDIUM, (string) __('Admin role %1 created.', $name), ['role' => $name]);
        } elseif ($old !== $name) {
            $this->eventLog->log(
                'role_saved',
                EventLog::MEDIUM,
                (string) __('Admin role %1 renamed to %2.', $old, $name),
                ['role' => $name, 'old_value' => $old, 'new_value' => $name]
            );
        }
    }

    public function roleDeleted(Role $role): void
    {
        if ($role->getRoleType() !== Group::ROLE_TYPE) {
            return;
        }
        $name = (string) $role->getRoleName();
        $this->eventLog->log('role_deleted', EventLog::HIGH, (string) __('Admin role %1 deleted.', $name), ['role' => $name]);
    }

    public function beforeRules(int $roleId): void
    {
        $this->rulesBefore[$roleId] = $this->allowed($roleId);
    }

    public function afterRules(int $roleId): void
    {
        if (!array_key_exists($roleId, $this->rulesBefore)) {
            return;
        }
        $before = $this->rulesBefore[$roleId];
        unset($this->rulesBefore[$roleId]);
        $after = $this->allowed($roleId);
        $added = array_values(array_diff($after, $before));
        $removed = array_values(array_diff($before, $after));
        if ($added === [] && $removed === []) {
            return;
        }
        $owner = $this->roleOwner($roleId);
        $all = in_array(self::ALL, $after, true);
        $summary = $all
            ? (string) __('now has access to everything')
            : (string) __('%1 permissions added, %2 removed', count($added), count($removed));
        $this->eventLog->log(
            'role_permissions_changed',
            $all || $owner['integration'] ? EventLog::HIGH : EventLog::MEDIUM,
            $owner['integration']
                ? (string) __('Permissions of API integration %1 changed: %2.', $owner['name'], $summary)
                : (string) __('Permissions of admin role %1 changed: %2.', $owner['name'], $summary),
            [
                'role' => $owner['name'],
                'count' => count($added) + count($removed),
                'new_value' => $all ? self::ALL : mb_substr(implode(', ', $added), 0, 2000),
                'old_value' => mb_substr(implode(', ', $removed), 0, 2000),
            ]
        );
    }

    public function beforeIntegration(Integration $integration): void
    {
        $id = (int) $integration->getId();
        $this->integrationsBefore[spl_object_id($integration)] = $id === 0 ? null : $this->integrationRow($id);
    }

    public function afterIntegration(Integration $integration): void
    {
        $key = spl_object_id($integration);
        if (!array_key_exists($key, $this->integrationsBefore)) {
            return;
        }
        $before = $this->integrationsBefore[$key];
        unset($this->integrationsBefore[$key]);
        $name = (string) $integration->getName();
        if ($before === null) {
            $this->eventLog->log(
                'integration_changed',
                EventLog::HIGH,
                (string) __('API integration %1 created.', $name),
                ['target' => $name, 'result' => 'created']
            );

            return;
        }
        $changed = [];
        foreach (self::INTEGRATION_FIELDS as $field) {
            if ((string) ($before[$field] ?? '') !== (string) $integration->getData($field)) {
                $changed[] = $field;
            }
        }
        if ($changed === []) {
            return;
        }
        $activated = in_array('status', $changed, true) && (int) $integration->getStatus() === Integration::STATUS_ACTIVE;
        $this->eventLog->log(
            'integration_changed',
            $activated ? EventLog::HIGH : EventLog::MEDIUM,
            $activated
                ? (string) __('API integration %1 activated; it can now use the Magento API.', $name)
                : (string) __('API integration %1 changed: %2.', $name, implode(', ', $changed)),
            ['target' => $name, 'setting' => implode(',', $changed), 'result' => $activated ? 'activated' : 'changed']
        );
    }

    public function integrationDeleted(Integration $integration): void
    {
        $name = (string) $integration->getName();
        $this->eventLog->log('integration_deleted', EventLog::MEDIUM, (string) __('API integration %1 deleted.', $name), ['target' => $name]);
    }

    public function adminTokenIssued(string $username): void
    {
        $username = mb_substr(preg_replace('/[\x00-\x1F\x7F]/', '', $username) ?? '', 0, 64);
        $this->eventLog->log(
            'admin_token_issued',
            EventLog::MEDIUM,
            (string) __('Admin API token issued for %1.', $username),
            ['target' => $username],
            $username
        );
    }

    /**
     * @return list<string>
     */
    private function allowed(int $roleId): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchCol(
            $connection->select()
                ->from($this->resource->getTableName('authorization_rule'), ['resource_id'])
                ->where('role_id = ?', $roleId)
                ->where('permission = ?', 'allow')
        );
        sort($rows);

        return array_map('strval', $rows);
    }

    /**
     * @return array{name: string, integration: bool}
     */
    private function roleOwner(int $roleId): array
    {
        $connection = $this->resource->getConnection();
        $role = $connection->fetchRow(
            $connection->select()
                ->from($this->resource->getTableName('authorization_role'), ['role_name', 'user_type', 'user_id'])
                ->where('role_id = ?', $roleId)
        );
        if (!is_array($role)) {
            return ['name' => '#' . $roleId, 'integration' => false];
        }
        if ((int) $role['user_type'] === UserContextInterface::USER_TYPE_INTEGRATION) {
            $row = $this->integrationRow((int) $role['user_id']);

            return ['name' => (string) ($row['name'] ?? '#' . $role['user_id']), 'integration' => true];
        }

        return ['name' => (string) $role['role_name'], 'integration' => false];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function integrationRow(int $id): ?array
    {
        $connection = $this->resource->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->resource->getTableName('integration'))->where('integration_id = ?', $id)
        );

        return is_array($row) ? $row : null;
    }
}
