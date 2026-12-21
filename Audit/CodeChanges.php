<?php

declare(strict_types=1);

namespace Solution25\Guard25\Audit;

use Composer\InstalledVersions;
use Magento\Framework\App\DeploymentConfig;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Magento cannot report module and Composer changes when they happen (they are made on the server, by
 * bin/magento or composer), so cron compares app/etc/config.php and the installed packages with the last run.
 */
class CodeChanges
{
    private const MODULES_KEY = 'snapshot.modules';
    private const PACKAGES_KEY = 'snapshot.packages';
    private const LISTED = 20;

    public function __construct(
        private readonly EventLog $eventLog,
        private readonly StateStore $store,
        private readonly DeploymentConfig $deploymentConfig
    ) {
    }

    public function check(): void
    {
        $this->checkModules();
        $this->checkPackages();
    }

    private function checkModules(): void
    {
        $this->deploymentConfig->resetData();
        $modules = $this->deploymentConfig->get('modules');
        if (!is_array($modules) || $modules === []) {
            return;
        }
        $current = array_map(static fn ($enabled): int => (int) $enabled, $modules);
        $known = $this->store->get(self::MODULES_KEY);
        $this->store->set(self::MODULES_KEY, $current);
        if ($known === []) {
            return;
        }
        foreach ($current as $module => $enabled) {
            if (!array_key_exists($module, $known)) {
                $this->moduleEvent('module_added', (string) $module, $enabled === 1);
            } elseif ((int) $known[$module] !== $enabled) {
                $this->moduleEvent($enabled ? 'module_enabled' : 'module_disabled', (string) $module, $enabled === 1);
            }
        }
        foreach (array_diff_key($known, $current) as $module => $enabled) {
            $this->moduleEvent('module_removed', (string) $module, false);
        }
    }

    private function moduleEvent(string $type, string $module, bool $enabled): void
    {
        $messages = [
            'module_added' => $enabled ? __('Module %1 added and enabled.', $module) : __('Module %1 added (disabled).', $module),
            'module_enabled' => __('Module %1 enabled.', $module),
            'module_disabled' => __('Module %1 disabled.', $module),
            'module_removed' => __('Module %1 removed.', $module),
        ];
        $severity = match ($type) {
            'module_added' => $enabled ? EventLog::HIGH : EventLog::MEDIUM,
            'module_enabled' => EventLog::HIGH,
            default => EventLog::MEDIUM,
        };
        if (str_starts_with($module, 'Magento_TwoFactorAuth') && $type === 'module_disabled') {
            $severity = EventLog::CRITICAL;
            $messages[$type] = __('Module %1 disabled: administrators log in without two-factor login.', $module);
        }
        $this->eventLog->log($type, $severity, (string) $messages[$type], ['module' => $module, 'source' => 'config.php'], 'guard25');
    }

    private function checkPackages(): void
    {
        if (!class_exists(InstalledVersions::class)) {
            return;
        }
        $current = [];
        foreach (InstalledVersions::getAllRawData() as $data) {
            foreach ($data['versions'] ?? [] as $name => $package) {
                if (isset($package['pretty_version']) && is_string($name) && preg_match('/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/', $name) === 1) {
                    $current[$name] = mb_substr((string) $package['pretty_version'], 0, 64);
                }
            }
        }
        if ($current === []) {
            return;
        }
        ksort($current);
        $known = $this->store->get(self::PACKAGES_KEY);
        $this->store->set(self::PACKAGES_KEY, $current);
        if ($known === []) {
            return;
        }
        $changes = [];
        foreach ($current as $name => $version) {
            if (!array_key_exists($name, $known)) {
                $changes[] = $name . ' ' . $version . ' ' . __('installed');
            } elseif ((string) $known[$name] !== $version) {
                $changes[] = $name . ' ' . $known[$name] . ' → ' . $version;
            }
        }
        foreach (array_diff_key($known, $current) as $name => $version) {
            $changes[] = $name . ' ' . $version . ' ' . __('removed');
        }
        if ($changes === []) {
            return;
        }
        $shown = array_slice($changes, 0, self::LISTED);
        $more = count($changes) - count($shown);
        $this->eventLog->log(
            'package_changed',
            EventLog::MEDIUM,
            (string) __('%1 Composer packages changed: %2', count($changes), implode('; ', $shown))
                . ($more > 0 ? ' ' . __('and %1 more.', $more) : '.'),
            ['count' => count($changes), 'package' => mb_substr(implode('; ', $changes), 0, 2000), 'source' => 'composer'],
            'guard25'
        );
    }
}
