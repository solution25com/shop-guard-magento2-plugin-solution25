<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\ConfigLock;

use Magento\Config\Model\Config;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Event;
use Magento\Framework\Event\Observer;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\InstallationId;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\ConfigLock\ConfigLock;
use Solution25\Guard25\ConfigLock\LockedException;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Observer\ConfigLockGuard;
use Solution25\Guard25\Plugin\ConfigSavePlugin;

// Partial mocks of Magento models keep their real data handling; not every test sets expectations on them.
#[AllowMockObjectsWithoutExpectations]
class ConfigLockTest extends TestCase
{
    /** @var array<string, array<string, mixed>> */
    private array $state = [];

    private function lock(bool $inPlan = true, bool $cli = false, ?EventLog $log = null): ConfigLock
    {
        $cloud = $this->createStub(Cloud::class);
        $cloud->method('has')->willReturn($inPlan);
        $store = $this->createStub(StateStore::class);
        $store->method('get')->willReturnCallback(fn (string $key): array => $this->state[$key] ?? []);
        $store->method('set')->willReturnCallback(function (string $key, array $value): void {
            $this->state[$key] = $value;
        });
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('hash')->willReturnCallback(static fn (string $data): string => hash_hmac('sha256', $data, 'crypt-key'));
        $installation = $this->createStub(InstallationId::class);
        $installation->method('baseUrl')->willReturn('https://shop.example.com/');
        $lock = new ConfigLock($cloud, $store, $encryptor, $installation, $log ?? $this->createStub(EventLog::class));
        (new \ReflectionProperty($lock, 'cli'))->setValue($lock, $cli);

        return $lock;
    }

    public function testLockedOnlyWithThePlanAndNeverOnTheCommandLine(): void
    {
        $this->assertTrue($this->lock()->applies());
        $this->assertFalse($this->lock(false)->applies(), 'not in the plan: nothing is locked');
        $this->assertTrue($this->lock(true, true)->isLocked());
        $this->assertFalse($this->lock(true, true)->applies(), 'the command line is never locked');
    }

    public function testUnlockIsSignedAndExpires(): void
    {
        $cli = $this->lock(true, true);
        $until = $cli->unlockFromServer(30);
        $this->assertEqualsWithDelta(time() + 1800, $until, 2);
        $this->assertSame($until, $this->lock()->unlockedUntil());
        $this->assertFalse($this->lock()->applies());

        $this->state[ConfigLock::STATE_KEY]['until'] = $until + 86400;
        $this->assertSame(0, $this->lock()->unlockedUntil(), 'a later time written into the database does not unlock');

        $this->state[ConfigLock::STATE_KEY] = ['until' => time() - 10, 'sig' => hash_hmac('sha256', 'guard25-unlock|' . (time() - 10) . '|https://shop.example.com/', 'crypt-key')];
        $this->assertSame(0, $this->lock()->unlockedUntil(), 'an unlock ends by itself');
        $this->assertSame(ConfigLock::MAX_MINUTES * 60, $this->lock(true, true)->unlockFromServer(999999) - time());
    }

    public function testBrowserCannotUnlock(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->lock()->unlockFromServer(30);
    }

    public function testProtectedSettings(): void
    {
        $this->assertTrue(ConfigLock::protects('admin/security/session_lifetime'));
        $this->assertTrue(ConfigLock::protects('web/secure/base_url'));
        $this->assertTrue(ConfigLock::protects('guard25/login/enabled'));
        $this->assertFalse(ConfigLock::protects('general/store_information/name'));
        $this->assertFalse(ConfigLock::protects('admin/emails/forgot_email_template'));
    }

    private function observer(string $path, bool $changed, string $event = 'config_data_save_before'): Observer
    {
        $value = $this->getMockBuilder(Value::class)->disableOriginalConstructor()->onlyMethods(['isValueChanged'])->getMock();
        $value->method('isValueChanged')->willReturn($changed);
        $value->setData(['path' => $path, 'scope' => 'default', 'scope_id' => 0]);

        return new Observer(['event' => new Event(['config_data' => $value, 'name' => $event])]);
    }

    public function testGuardStopsChangesOfLockedSettingsOnly(): void
    {
        $guard = new ConfigLockGuard($this->lock());
        $guard->execute($this->observer('general/locale/code', true));
        $guard->execute($this->observer('admin/security/session_lifetime', false));
        (new ConfigLockGuard($this->lock(true, true)))->execute($this->observer('admin/security/session_lifetime', true));
        $this->expectException(LockedException::class);
        $guard->execute($this->observer('admin/security/session_lifetime', true));
    }

    public function testGuardStopsResetToDefault(): void
    {
        $this->expectException(LockedException::class);
        (new ConfigLockGuard($this->lock()))->execute($this->observer('web/secure/base_url', false, 'config_data_delete_before'));
    }

    public function testPluginLogsTheRefusalAfterTheRollback(): void
    {
        $log = $this->createMock(EventLog::class);
        $log->expects($this->once())->method('log')->with(
            'lock_blocked',
            EventLog::CRITICAL,
            $this->stringContains('admin/security/session_lifetime'),
            $this->callback(static fn (array $context): bool => $context['setting'] === 'admin/security/session_lifetime' && $context['result'] === 'refused')
        );
        $plugin = new ConfigSavePlugin($this->lock(true, false, $log));
        try {
            $plugin->aroundSave($this->createStub(Config::class), static function (): never {
                throw new LockedException('admin/security/session_lifetime', 'default');
            });
            $this->fail('the refusal must reach the admin');
        } catch (LockedException $exception) {
            $this->assertStringContainsString('guard25:unlock', $exception->getMessage());
        }
    }
}
