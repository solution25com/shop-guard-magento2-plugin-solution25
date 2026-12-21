<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\IpBlocking;

use Magento\Framework\App\State;
use Magento\Framework\Exception\AuthenticationException;
use Magento\Framework\Exception\EmailNotConfirmedException;
use Magento\Framework\Exception\InvalidEmailOrPasswordException;
use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\LoginGuard;

class LoginGuardTest extends TestCase
{
    public function testWrongPasswordIsCountedOncePerRequest(): void
    {
        $blocker = $this->createMock(Blocker::class);
        $blocker->expects(self::once())->method('recordFailure')->with('shopper@example.test', 'api');
        $guard = $this->guard($blocker, 'webapi_rest');

        $guard->failed(new InvalidEmailOrPasswordException(__('wrong')), 'shopper@example.test', 'customer');
        $guard->failed(new AuthenticationException(__('wrong')), 'shopper@example.test', 'customer');
    }

    public function testEachLoginInOneRequestIsCounted(): void
    {
        // e.g. three generateCustomerToken mutations in one GraphQL request, each through two plugins.
        $blocker = $this->createMock(Blocker::class);
        $blocker->expects(self::exactly(3))->method('recordFailure');
        $guard = $this->guard($blocker, 'graphql');

        for ($i = 0; $i < 3; $i++) {
            $guard->refuseBlocked(); // token plugin
            $guard->refuseBlocked(); // AccountManagement plugin inside it
            $guard->failed(new InvalidEmailOrPasswordException(__('wrong')), 'shopper@example.test', 'customer');
            $guard->failed(new InvalidEmailOrPasswordException(__('wrong')), 'shopper@example.test', 'customer');
        }
    }

    public function testUnconfirmedAccountAndOtherErrorsAreNotCounted(): void
    {
        $blocker = $this->createMock(Blocker::class);
        $blocker->expects(self::never())->method('recordFailure');
        $guard = $this->guard($blocker, 'frontend');

        $guard->failed(new EmailNotConfirmedException(__('confirm')), 'a@example.test', 'customer');
        $guard->failed(new LocalizedException(__('other')), 'a@example.test', 'customer');
    }

    public function testBlockedAddressIsRefusedAndHitCounted(): void
    {
        $blocker = $this->createMock(Blocker::class);
        $blocker->method('currentBlock')->willReturn(['ip' => '203.0.113.9', 'is_permanent' => 1, 'blocked_until' => Blocker::PERMANENT_UNTIL]);
        $blocker->method('message')->willReturn('ACCESS DENIED.');
        $blocker->expects(self::once())->method('addHit')->with('203.0.113.9');

        $this->expectException(AuthenticationException::class);
        $this->expectExceptionMessage('ACCESS DENIED.');
        $this->guard($blocker, 'frontend')->refuseBlocked();
    }

    public function testCountingErrorsNeverBreakTheLogin(): void
    {
        $blocker = $this->createStub(Blocker::class);
        $blocker->method('recordFailure')->willThrowException(new \RuntimeException('database gone'));
        $guard = $this->guard($blocker, 'frontend');

        $guard->failed(new InvalidEmailOrPasswordException(__('wrong')), 'a@example.test', 'customer');
        $guard->succeeded();
        self::assertTrue(true);
    }

    private function guard(Blocker $blocker, string $area): LoginGuard
    {
        $state = $this->createStub(State::class);
        $state->method('getAreaCode')->willReturn($area);

        return new LoginGuard($blocker, $this->createStub(EventLog::class), $state);
    }
}
