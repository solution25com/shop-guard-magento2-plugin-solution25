<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Audit;

use Magento\Config\Model\Config\TypePool;
use Magento\Framework\App\Config\Value;
use Magento\Framework\App\ResourceConnection;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Audit\ConfigChanges;
use Solution25\Guard25\EventLog\EventLog;

#[AllowMockObjectsWithoutExpectations]
class ConfigChangesTest extends TestCase
{
    /** @var list<array{type: string, severity: string, message: string, context: array<string, mixed>}> */
    private array $logged = [];

    public function testHeadScriptsAreCritical(): void
    {
        $this->reset('design/head/includes', '<script src="https://evil.example/x.js"></script>');

        self::assertSame(EventLog::CRITICAL, $this->logged[0]['severity']);
        self::assertStringContainsString('evil.example', $this->logged[0]['message']);
    }

    public function testSecurityPathsAreHigh(): void
    {
        $this->reset('admin/security/session_lifetime', '900');

        self::assertSame(EventLog::HIGH, $this->logged[0]['severity']);
    }

    public function testOtherPathsAreLow(): void
    {
        $this->reset('general/store_information/name', 'Shop');

        self::assertSame(EventLog::LOW, $this->logged[0]['severity']);
    }

    public function testSecretsAreNeverLogged(): void
    {
        $this->reset('payment/some_gateway/api_key', 'sk_live_123456');

        self::assertStringNotContainsString('sk_live', $this->logged[0]['message']);
        self::assertStringNotContainsString('sk_live', (string) json_encode($this->logged[0]['context']));
    }

    public function testSensitivePathFromTypePoolIsHidden(): void
    {
        $this->reset('carriers/some/account', 'acct-998877', true);

        self::assertStringNotContainsString('acct-998877', $this->logged[0]['message']);
    }

    private function reset(string $path, string $oldValue, bool $sensitive = false): void
    {
        $log = $this->createStub(EventLog::class);
        $log->method('log')->willReturnCallback(function (string $type, string $severity, string $message, array $context = []): int {
            $this->logged[] = ['type' => $type, 'severity' => $severity, 'message' => $message, 'context' => $context];

            return 1;
        });
        $typePool = $this->createStub(TypePool::class);
        $typePool->method('isPresent')->willReturn($sensitive);
        $value = $this->getMockBuilder(Value::class)->disableOriginalConstructor()->onlyMethods([])->getMock();
        $value->setData(['path' => $path, 'scope' => 'default', 'scope_id' => 0, 'value' => $oldValue]);

        (new ConfigChanges($log, $this->createStub(ResourceConnection::class), $typePool))->afterDelete($value);
    }
}
