<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Integration\Controller\Adminhtml;

use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\ResourceConnection;
use Magento\TestFramework\TestCase\AbstractBackendController;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\IpBlocking\Settings;

/**
 * @magentoAppArea adminhtml
 * @magentoDbIsolation enabled
 */
class SettingsSaveTest extends AbstractBackendController
{
    protected $resource = 'Solution25_Guard25::settings';
    protected $uri = 'backend/guard25/settings/save';
    protected $httpMethod = HttpRequest::METHOD_POST;

    protected function tearDown(): void
    {
        $this->_objectManager->removeSharedInstance(Cloud::class);
        parent::tearDown();
    }

    public function testSavesCleanValuesAndLogsWhatWasSwitchedOff(): void
    {
        $this->plan(true);
        $this->getRequest()->setMethod(HttpRequest::METHOD_POST)->setPostValue([
            // "enabled" missing: IP blocking switched off.
            'max_attempts' => '500',
            'window' => '7',
            'duration' => '60',
            'scope' => 'login',
            'source' => 'REMOTE_ADDR',
            'allowlist' => "198.51.100.0/24\nnot-an-ip",
            'retention_days' => '90',
            'leaked' => '1',
            'leaked_customers' => '1',
            'scan_auto' => '1',
            'offsite_log' => '1',
            'alerts' => '1',
            'alert_recipients' => 'security@example.invalid, broken@',
            'min_severity' => 'critical',
            'cooldown' => '15',
            'digest' => '1',
            'alerts_users' => '1',
        ]);
        $this->dispatch($this->uri);
        $this->assertRedirect($this->stringContains('guard25/settings'));

        $settings = $this->_objectManager->create(Settings::class);
        $this->assertSame('0', (string) $settings->get('login/enabled'));
        $this->assertSame('50', (string) $settings->get('login/max_attempts'), 'capped at 50');
        $this->assertSame('15', (string) $settings->get('login/window'), 'unknown choice falls back');
        $this->assertSame('login', $settings->get('login/scope'));
        $this->assertSame('198.51.100.0/24', $settings->get('ip/allowlist'));
        $this->assertSame('security@example.invalid', $settings->get('alerts/recipients'));
        $this->assertSame('critical', $settings->get('alerts/min_severity'));

        $connection = $this->_objectManager->get(ResourceConnection::class)->getConnection();
        $severity = $connection->fetchOne(
            $connection->select()->from($connection->getTableName('guard25_event'), ['severity'])
                ->where('event_type = ?', 'settings_changed')->order('event_id DESC')->limit(1)
        );
        $this->assertSame('critical', $severity, 'switching a protection off is critical');
    }

    /**
     * Without email alerts and the off-site log in the plan, their fields are not on the page: saving
     * must keep what is stored, not switch them off or empty them.
     */
    public function testKeepsSettingsOfFeaturesNotInThePlan(): void
    {
        $settings = $this->_objectManager->create(Settings::class);
        $settings->save(['alerts/recipients' => 'kept@example.invalid', 'alerts/enabled' => 1, 'log/offsite' => 1]);
        $this->plan(false);
        $this->getRequest()->setMethod(HttpRequest::METHOD_POST)->setPostValue([
            'enabled' => '1', 'max_attempts' => '', 'window' => '15', 'duration' => '60', 'scope' => 'site',
            'source' => 'REMOTE_ADDR', 'retention_days' => '90',
        ]);
        $this->dispatch($this->uri);

        $settings = $this->_objectManager->create(Settings::class);
        $this->assertSame('kept@example.invalid', $settings->get('alerts/recipients'));
        $this->assertSame('1', (string) $settings->get('alerts/enabled'));
        $this->assertSame('1', (string) $settings->get('log/offsite'));
        $this->assertSame('3', (string) $settings->get('login/max_attempts'), 'an empty field keeps the value, it never becomes 1');
    }

    private function plan(bool $everything): void
    {
        $cloud = $this->createStub(Cloud::class);
        $cloud->method('has')->willReturn($everything);
        $this->_objectManager->addSharedInstance($cloud, Cloud::class);
    }
}
