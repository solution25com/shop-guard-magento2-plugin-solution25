<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Integration\ConfigLock;

use Magento\Config\Model\Config;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\TestFramework\Helper\Bootstrap;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\ConfigLock\ConfigLock;
use Solution25\Guard25\ConfigLock\LockedException;

/**
 * The lock with Magento's own configuration save: refused inside the save transaction, the old value
 * stays, and the refusal is still in the activity log after the rollback.
 *
 * @magentoAppArea adminhtml
 * @magentoAppIsolation enabled
 * @magentoDbIsolation disabled
 */
class ConfigLockTest extends TestCase
{
    private const PATH = 'admin/security/session_lifetime';

    protected function setUp(): void
    {
        $om = Bootstrap::getObjectManager();
        $cloud = $this->createStub(Cloud::class);
        $cloud->method('has')->willReturnCallback(static fn (string $feature): bool => $feature === 'config_lock');
        $om->addSharedInstance($cloud, Cloud::class);
        $om->removeSharedInstance(ConfigLock::class);
        $lock = $om->get(ConfigLock::class);
        // Tests run on the command line, which is never locked: act as a browser request.
        (new \ReflectionProperty($lock, 'cli'))->setValue($lock, false);
        $om->get(WriterInterface::class)->save(self::PATH, '900');
        $om->get(\Magento\Framework\App\Config\ReinitableConfigInterface::class)->reinit();
    }

    protected function tearDown(): void
    {
        $om = Bootstrap::getObjectManager();
        $om->get(WriterInterface::class)->delete(self::PATH);
        $om->removeSharedInstance(Cloud::class);
        $om->removeSharedInstance(ConfigLock::class);
        $connection = $om->get(ResourceConnection::class)->getConnection();
        $connection->delete($connection->getTableName('guard25_event'), ['event_type = ?' => 'lock_blocked']);
    }

    public function testLockedSettingCannotBeChanged(): void
    {
        $om = Bootstrap::getObjectManager();
        $this->assertTrue($om->get(ConfigLock::class)->applies());

        try {
            $this->save('1800');
            $this->fail('The locked setting was saved.');
        } catch (LockedException $exception) {
            $this->assertSame(self::PATH, $exception->path());
        }

        $this->assertSame('900', $this->stored());
        $connection = $om->get(ResourceConnection::class)->getConnection();
        $logged = $connection->fetchOne(
            $connection->select()->from($connection->getTableName('guard25_event'), ['severity'])
                ->where('event_type = ?', 'lock_blocked')->order('event_id DESC')->limit(1)
        );
        $this->assertSame('critical', $logged, 'the refusal survives the rollback');
    }

    public function testUnlockFromTheServerAllowsChanges(): void
    {
        $lock = Bootstrap::getObjectManager()->get(ConfigLock::class);
        (new \ReflectionProperty($lock, 'cli'))->setValue($lock, true);
        $lock->unlockFromServer(5);
        (new \ReflectionProperty($lock, 'cli'))->setValue($lock, false);
        $this->assertFalse($lock->applies());

        $this->save('1800');
        $this->assertSame('1800', $this->stored());

        (new \ReflectionProperty($lock, 'cli'))->setValue($lock, true);
        $lock->lockFromServer();
        (new \ReflectionProperty($lock, 'cli'))->setValue($lock, false);
        $this->assertTrue($lock->applies());
    }

    public function testOtherSettingsStayEditable(): void
    {
        $config = Bootstrap::getObjectManager()->create(Config::class);
        $config->setSection('general')->setGroups(['store_information' => ['fields' => ['name' => ['value' => 'guard25 test shop']]]]);
        $config->save();
        $this->assertSame('guard25 test shop', Bootstrap::getObjectManager()->get(ScopeConfigInterface::class)->getValue('general/store_information/name'));
        Bootstrap::getObjectManager()->get(WriterInterface::class)->delete('general/store_information/name');
    }

    private function save(string $value): void
    {
        $config = Bootstrap::getObjectManager()->create(Config::class);
        $config->setSection('admin')->setGroups(['security' => ['fields' => ['session_lifetime' => ['value' => $value]]]]);
        $config->save();
    }

    private function stored(): string
    {
        $connection = Bootstrap::getObjectManager()->get(ResourceConnection::class)->getConnection();

        return (string) $connection->fetchOne(
            $connection->select()->from($connection->getTableName('core_config_data'), ['value'])
                ->where('path = ?', self::PATH)->where('scope = ?', 'default')
        );
    }
}
