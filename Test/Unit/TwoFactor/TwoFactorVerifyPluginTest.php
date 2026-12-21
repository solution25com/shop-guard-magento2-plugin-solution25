<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\TwoFactor;

use Magento\Framework\DataObject;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;
use Magento\TwoFactorAuth\Model\Provider\Engine\Google;
use Magento\User\Model\User;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Plugin\TwoFactorVerifyPlugin;
use Solution25\Guard25\TwoFactor\RecoveryCodes;
use Solution25\Guard25\TwoFactor\WrongCodes;

class TwoFactorVerifyPluginTest extends TestCase
{
    private function user(): User
    {
        $user = $this->createStub(User::class);
        $user->method('getId')->willReturn(7);
        $user->method('getUserName')->willReturn('jane');

        return $user;
    }

    private function config(bool $active): UserConfigManagerInterface
    {
        $config = $this->createStub(UserConfigManagerInterface::class);
        $config->method('isProviderConfigurationActive')->willReturn($active);

        return $config;
    }

    public function testRecoveryCodeFormat(): void
    {
        $this->assertTrue(RecoveryCodes::looksLikeCode('abcde-fghjk'));
        $this->assertTrue(RecoveryCodes::looksLikeCode(' ABCDE-FGHJK '));
        $this->assertFalse(RecoveryCodes::looksLikeCode('123456'));
        $this->assertFalse(RecoveryCodes::looksLikeCode('abcde-fghj'));
        $this->assertFalse(RecoveryCodes::looksLikeCode(''));
    }

    public function testPausedAccountIsRefusedWithoutCheckingTheCode(): void
    {
        $wrong = $this->createMock(WrongCodes::class);
        $wrong->method('isPaused')->willReturn(true);
        $wrong->expects($this->never())->method('record');
        $plugin = new TwoFactorVerifyPlugin($this->createStub(RecoveryCodes::class), $wrong, $this->config(true), $this->createStub(EventLog::class));
        $called = false;
        $result = $plugin->aroundVerify($this->createStub(Google::class), function () use (&$called) {
            $called = true;

            return true;
        }, $this->user(), new DataObject(['tfa_code' => '123456']));
        $this->assertFalse($result);
        $this->assertFalse($called);
    }

    public function testRightAppCodeClearsTheCounter(): void
    {
        $wrong = $this->createMock(WrongCodes::class);
        $wrong->expects($this->once())->method('clear')->with(7);
        $plugin = new TwoFactorVerifyPlugin($this->createStub(RecoveryCodes::class), $wrong, $this->config(true), $this->createStub(EventLog::class));
        $this->assertTrue($plugin->aroundVerify($this->createStub(Google::class), fn () => true, $this->user(), new DataObject(['tfa_code' => '123456'])));
    }

    public function testRecoveryCodeIsAcceptedOnceAndLogged(): void
    {
        $codes = $this->createMock(RecoveryCodes::class);
        $codes->expects($this->once())->method('use')->with(7, 'abcde-fghjk')->willReturn(2);
        $log = $this->createMock(EventLog::class);
        $log->expects($this->once())->method('log')->with('twofa_recovery_used', EventLog::HIGH);
        $wrong = $this->createMock(WrongCodes::class);
        $wrong->expects($this->never())->method('record');
        $plugin = new TwoFactorVerifyPlugin($codes, $wrong, $this->config(true), $log);
        $this->assertTrue($plugin->aroundVerify($this->createStub(Google::class), fn () => false, $this->user(), new DataObject(['tfa_code' => 'abcde-fghjk'])));
    }

    public function testWrongCodeIsCounted(): void
    {
        $codes = $this->createStub(RecoveryCodes::class);
        $codes->method('use')->willReturn(null);
        $wrong = $this->createMock(WrongCodes::class);
        $wrong->expects($this->once())->method('record');
        $plugin = new TwoFactorVerifyPlugin($codes, $wrong, $this->config(true), $this->createStub(EventLog::class));
        $this->assertFalse($plugin->aroundVerify($this->createStub(Google::class), fn () => false, $this->user(), new DataObject(['tfa_code' => 'abcde-fghjk'])));
    }

    public function testRecoveryCodesDoNotWorkBeforeTheAppIsSetUp(): void
    {
        $codes = $this->createMock(RecoveryCodes::class);
        $codes->expects($this->never())->method('use');
        $wrong = $this->createMock(WrongCodes::class);
        $wrong->expects($this->never())->method('record');
        $plugin = new TwoFactorVerifyPlugin($codes, $wrong, $this->config(false), $this->createStub(EventLog::class));
        $this->assertFalse($plugin->aroundVerify($this->createStub(Google::class), fn () => false, $this->user(), new DataObject(['tfa_code' => 'abcde-fghjk'])));
    }
}
