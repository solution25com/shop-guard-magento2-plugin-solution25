<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Audit;

use Magento\Framework\Encryption\EncryptorInterface;
use Magento\User\Model\User;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Audit\AdminLogin;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Firewall\IpReputation;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\ClientIp;

#[AllowMockObjectsWithoutExpectations]
class AdminLoginTest extends TestCase
{
    /** @var list<string> */
    private array $logged = [];

    /** @var array<string, array<string, mixed>> */
    private array $state = [];

    private string $ip = '';

    public function testFirstLoginIsNotNewIp(): void
    {
        $this->login('198.51.100.1');

        self::assertSame(['login_success'], $this->logged);
    }

    public function testSecondAddressIsNewIpOnce(): void
    {
        $this->login('198.51.100.1');
        $this->login('198.51.100.2');
        $this->login('198.51.100.2');
        $this->login('198.51.100.1');

        self::assertSame(['login_success', 'login_success', 'new_ip_login', 'login_success', 'login_success'], $this->logged);
    }

    public function testKeepsAtMostTwentyAddresses(): void
    {
        for ($i = 1; $i <= 25; $i++) {
            $this->login('198.51.100.' . $i);
        }

        self::assertCount(20, $this->state['known_ips.7']);
    }

    public function testFailedLoginStripsControlCharacters(): void
    {
        $messages = [];
        $log = $this->createStub(EventLog::class);
        $log->method('log')->willReturnCallback(function (string $type, string $severity, string $message) use (&$messages): int {
            $messages[] = $message;

            return 1;
        });
        $blocker = $this->createMock(Blocker::class);
        $blocker->expects(self::once())->method('recordFailure')->with('evilname', 'admin');
        $audit = new AdminLogin($log, $this->createStub(StateStore::class), $this->createStub(EncryptorInterface::class), $this->createStub(ClientIp::class), $blocker, $this->createStub(IpReputation::class));
        $audit->failed("evil\r\nname");

        self::assertSame(['Failed admin login as "evilname".'], $messages);
    }

    private function login(string $ip): void
    {
        $this->ip = $ip;
        $log = $this->createStub(EventLog::class);
        $log->method('log')->willReturnCallback(function (string $type): int {
            $this->logged[] = $type;

            return 1;
        });
        $store = $this->createStub(StateStore::class);
        $store->method('get')->willReturnCallback(fn (string $key): array => $this->state[$key] ?? []);
        $store->method('set')->willReturnCallback(function (string $key, array $value): void {
            $this->state[$key] = $value;
        });
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('hash')->willReturnCallback(static fn (string $data): string => hash('sha256', $data));
        $clientIp = $this->createStub(ClientIp::class);
        $clientIp->method('get')->willReturnCallback(fn (): string => $this->ip);
        $user = $this->getMockBuilder(User::class)->disableOriginalConstructor()->onlyMethods(['getUserName', 'getId'])->getMock();
        $user->method('getUserName')->willReturn('admin');
        $user->method('getId')->willReturn(7);

        (new AdminLogin($log, $store, $encryptor, $clientIp, $this->createStub(Blocker::class), $this->createStub(IpReputation::class)))->succeeded($user);
    }
}
