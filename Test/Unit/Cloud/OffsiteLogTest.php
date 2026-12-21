<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Cloud;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\OffsiteLog;
use Solution25\Guard25\Cloud\SecurityReports;

class OffsiteLogTest extends TestCase
{
    /**
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    private function map(string $type, array $context = [], string $severity = 'high'): array
    {
        return OffsiteLog::map([
            'event_id' => '42',
            'event_type' => $type,
            'severity' => $severity,
            'username' => 'admin',
            'ip' => '203.0.113.9',
            'context' => json_encode($context),
            'created_at' => '2026-12-15 10:00:00',
        ]);
    }

    public function testAgreedEventNamesAndSummary(): void
    {
        $item = $this->map('admin_created', ['target' => 'eve', 'role' => 'Administrators', 'user_agent' => 'curl']);
        $this->assertSame(42, $item['id']);
        $this->assertSame('admin.user_created', $item['event']);
        $this->assertSame('2026-12-15T10:00:00Z', $item['occurredAt']);
        $this->assertSame(['actor' => 'admin', 'client_ip' => '203.0.113.9', 'severity' => 'high', 'target' => 'eve', 'role' => 'Administrators'], $item['context']);
        $this->assertArrayNotHasKey('user_agent', $item['context'], 'the browser is never sent');

        $this->assertSame('two_factor.cli_reset', $this->map('twofa_reset', ['source' => 'cli'])['event']);
        $this->assertSame('two_factor.admin_reset', $this->map('twofa_reset', ['source' => 'admin'])['event']);
        $this->assertSame('admin.integration_created', $this->map('integration_changed', ['result' => 'created'])['event']);
        $this->assertSame('admin.user_email_changed', $this->map('admin_changed', ['setting' => 'email'])['event']);
        $this->assertSame('admin.user_activated', $this->map('admin_changed', ['new_value' => 'active'])['event']);
        $this->assertSame('admin.role_created', $this->map('role_saved', ['role' => 'Staff'])['event']);
        $this->assertSame('role.saved', $this->map('role_saved', ['role' => 'Staff', 'old_value' => 'Old'])['event'], 'a rename is no new role');
        $this->assertSame('login.failed', $this->map('login_failed', [], 'low')['event']);
        $this->assertSame('admin_login.ip_locked', $this->map('ip_blocked', ['source' => 'admin'])['event']);
        $this->assertSame('ip.blocked', $this->map('ip_blocked', ['source' => 'storefront'])['event']);
        $this->assertSame('plugin.activated', $this->map('module_enabled', ['module' => 'Acme_Pay'])['event']);
        $this->assertSame('Acme_Pay', $this->map('module_enabled', ['module' => 'Acme_Pay'])['context']['extension']);
    }

    public function testConfigLockAndScan(): void
    {
        $unlock = $this->map('lock_changed', ['action' => 'unlock', 'minutes' => 30]);
        $this->assertSame('config_lock.temporary_unlock', $unlock['event']);
        $this->assertSame('unlocked for 30 minutes', $unlock['context']['result']);
        $this->assertSame('config_lock.enabled', $this->map('lock_changed', ['action' => 'lock'], 'medium')['event']);

        $scan = $this->map('scan_finished', ['new' => 3, 'critical' => 1], 'critical');
        $this->assertSame('scan.new_findings', $scan['event']);
        $this->assertSame(3, $scan['context']['count']);
        $this->assertSame('scan.finished', $this->map('scan_finished', ['new' => 0], 'info')['event']);
        $this->assertSame('scan.finished', $this->map('scan_finished', ['new' => 2], 'medium')['event'], 'only serious findings alert');
    }

    public function testSettingsSwitches(): void
    {
        $off = $this->map('settings_changed', ['keys' => 'log/retention_days,log/offsite', 'off' => 'log/offsite'], 'critical');
        $this->assertSame('configuration.changed', $off['event']);
        $this->assertSame('guard25.offsite_log', $off['context']['setting'], 'the name the service alerts on');
        $this->assertSame('off', $off['context']['result']);
        $this->assertSame('high', $off['context']['severity']);

        $ipOff = $this->map('settings_changed', ['keys' => 'login/window,login/enabled', 'off' => 'login/enabled']);
        $this->assertSame('guard25.ip_blocking_enabled', $ipOff['context']['setting']);
        $this->assertSame('off', $ipOff['context']['result']);

        $plain = $this->map('settings_changed', ['keys' => 'log/retention_days', 'off' => ''], 'high');
        $this->assertSame('guard25.log_retention_days', $plain['context']['setting']);
        $this->assertArrayNotHasKey('result', $plain['context']);

        $magento = $this->map('config_changed', ['setting' => 'web/secure/base_url'], 'critical');
        $this->assertSame('magento.web/secure/base_url', $magento['context']['setting']);
    }

    public function testOffsiteSwitch(): void
    {
        $event = static fn (string $keys, string $off): array => ['event_type' => 'settings_changed', 'data' => ['keys' => $keys, 'off' => $off]];
        $this->assertFalse(OffsiteLog::offsiteSwitch($event('log/offsite', 'log/offsite')));
        $this->assertTrue(OffsiteLog::offsiteSwitch($event('scan/auto,log/offsite', 'scan/auto')));
        $this->assertNull(OffsiteLog::offsiteSwitch($event('scan/auto', 'scan/auto')));
        $this->assertNull(OffsiteLog::offsiteSwitch(['event_type' => 'config_changed', 'data' => ['keys' => 'log/offsite']]));
    }

    public function testContextLimits(): void
    {
        $context = ['long' => str_repeat('a', 3000), 'Bad-Key' => 'x', 'nested' => 'ok'];
        for ($i = 0; $i < 40; $i++) {
            $context['k' . $i] = $i;
        }
        $item = $this->map('custom_event', $context);
        $this->assertCount(32, $item['context']);
        $this->assertSame(2000, mb_strlen($item['context']['long']));
        $this->assertArrayNotHasKey('Bad-Key', $item['context']);
        $this->assertSame('event.unknown', OffsiteLog::map(['event_id' => 1, 'event_type' => '', 'created_at' => ''])['event']);
    }

    public function testCustomerLoginFailures(): void
    {
        $this->assertTrue(SecurityReports::isCustomerFailure(['role' => 'customer', 'source' => 'api']));
        $this->assertFalse(SecurityReports::isCustomerFailure(['role' => 'admin', 'source' => 'api']));
        $this->assertTrue(SecurityReports::isCustomerFailure(['source' => 'storefront']));
        $this->assertTrue(SecurityReports::isCustomerFailure(['source' => 'graphql']));
        $this->assertFalse(SecurityReports::isCustomerFailure(['source' => 'api']));
        $this->assertFalse(SecurityReports::isCustomerFailure([]));
    }
}
