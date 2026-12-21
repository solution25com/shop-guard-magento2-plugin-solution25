<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\TwoFactor;

use Magento\User\Api\Data\UserInterface;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\TwoFactor\RecoveryCodes;
use Solution25\Guard25\TwoFactor\WrongCodes;

class WrongCodesTest extends TestCase
{
    /** @var array<string, array<string, mixed>> */
    private array $state = [];

    /** @var list<array{string, string}> */
    private array $logged = [];

    private function wrongCodes(?Blocker $blocker = null): WrongCodes
    {
        $store = $this->createStub(StateStore::class);
        $store->method('get')->willReturnCallback(fn (string $key): array => $this->state[$key] ?? []);
        $store->method('set')->willReturnCallback(function (string $key, array $value): void {
            $this->state[$key] = $value;
        });
        $store->method('delete')->willReturnCallback(function (string $key): void {
            unset($this->state[$key]);
        });
        $log = $this->createStub(EventLog::class);
        $log->method('log')->willReturnCallback(function (string $type, string $severity): int {
            $this->logged[] = [$type, $severity];

            return 1;
        });

        return new WrongCodes($store, $log, $blocker ?? $this->createStub(Blocker::class));
    }

    private function user(): UserInterface
    {
        $user = $this->createStub(UserInterface::class);
        $user->method('getId')->willReturn(7);
        $user->method('getUserName')->willReturn('anna');

        return $user;
    }

    public function testTenWrongCodesPauseTheAccount(): void
    {
        $blocker = $this->createMock(Blocker::class);
        $blocker->expects($this->exactly(10))->method('recordFailure')->with('anna', 'two_factor');
        $codes = $this->wrongCodes($blocker);

        for ($i = 1; $i < WrongCodes::ACCOUNT_LIMIT; $i++) {
            $codes->record($this->user());
        }
        $this->assertFalse($codes->isPaused(7));
        $codes->record($this->user());
        $this->assertTrue($codes->isPaused(7));
        $this->assertFalse($codes->isPaused(8), 'other accounts are not paused');
        $this->assertContains(['twofa_paused', EventLog::HIGH], $this->logged);
        $this->assertCount(11, $this->logged, 'every wrong code is logged, plus the pause');

        $codes->clear(7);
        $this->assertFalse($codes->isPaused(7));
    }

    public function testOldWrongCodesStopCounting(): void
    {
        $codes = $this->wrongCodes();
        $this->state['twofa_fails.7'] = ['first' => time() - WrongCodes::PAUSE_SECONDS - 5, 'count' => 9];
        $codes->record($this->user());
        $this->assertFalse($codes->isPaused(7));
        $this->assertSame(1, $this->state['twofa_fails.7']['count']);
    }

    public function testABrokenBlockerNeverBreaksTheLogin(): void
    {
        $blocker = $this->createStub(Blocker::class);
        $blocker->method('recordFailure')->willThrowException(new \RuntimeException('database gone'));
        $this->wrongCodes($blocker)->record($this->user());
        $this->assertSame(1, $this->state['twofa_fails.7']['count']);
    }

    public function testRecoveryCodeShape(): void
    {
        $this->assertTrue(RecoveryCodes::looksLikeCode('abcde-fghjk'));
        $this->assertTrue(RecoveryCodes::looksLikeCode(' ABCDE FGHJK '));
        $this->assertFalse(RecoveryCodes::looksLikeCode('123456'), 'app codes are not recovery codes');
        $this->assertFalse(RecoveryCodes::looksLikeCode('abcde-fghjk-x'));
    }
}
