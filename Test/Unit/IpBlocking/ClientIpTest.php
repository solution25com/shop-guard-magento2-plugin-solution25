<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\IpBlocking;

use Magento\Framework\App\Request\Http as HttpRequest;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\IpBlocking\ClientIp;
use Solution25\Guard25\IpBlocking\Settings;

class ClientIpTest extends TestCase
{
    public function testUsesRemoteAddrByDefaultAndIgnoresHeaders(): void
    {
        self::assertSame('192.0.2.10', $this->ip('REMOTE_ADDR', [], ['HTTP_X_FORWARDED_FOR' => '203.0.113.9']));
    }

    public function testForwardedForIsReadFromTheRightSkippingTrustedProxies(): void
    {
        $server = ['HTTP_X_FORWARDED_FOR' => '6.6.6.6, 203.0.113.9, 10.0.0.2, 10.0.0.3', 'REMOTE_ADDR' => '10.0.0.4'];

        self::assertSame('203.0.113.9', $this->ip('HTTP_X_FORWARDED_FOR', ['10.0.0.0/8'], $server));
    }

    public function testHeaderFromAnAddressThatIsNotATrustedProxyIsIgnored(): void
    {
        $server = ['HTTP_X_FORWARDED_FOR' => '203.0.113.9', 'HTTP_X_REAL_IP' => '203.0.113.9'];

        self::assertSame('192.0.2.10', $this->ip('HTTP_X_FORWARDED_FOR', ['10.0.0.0/8'], $server));
        self::assertSame('192.0.2.10', $this->ip('HTTP_X_REAL_IP', ['10.0.0.0/8'], $server));
    }

    public function testPaddingCannotPushTheRealAddressOutOfAnOverlongHeader(): void
    {
        // The proxy appends the real address at the end; the visitor sends a long fake list before it.
        $fake = implode(', ', array_fill(0, 200, '203.0.113.99'));
        $server = ['HTTP_X_FORWARDED_FOR' => $fake . ', 198.51.100.7', 'REMOTE_ADDR' => '10.0.0.5'];

        self::assertSame('198.51.100.7', $this->ip('HTTP_X_FORWARDED_FOR', ['10.0.0.5'], $server));
    }

    public function testForgedLeftmostForwardedForIsNotTrusted(): void
    {
        $server = ['HTTP_X_FORWARDED_FOR' => '6.6.6.6, 203.0.113.9'];

        self::assertSame('203.0.113.9', $this->ip('HTTP_X_FORWARDED_FOR', [], $server));
    }

    public function testSingleValueHeader(): void
    {
        self::assertSame('203.0.113.9', $this->ip('HTTP_CF_CONNECTING_IP', [], ['HTTP_CF_CONNECTING_IP' => '203.0.113.9']));
    }

    public function testInvalidHeaderFallsBackToRemoteAddr(): void
    {
        self::assertSame('192.0.2.10', $this->ip('HTTP_X_REAL_IP', [], ['HTTP_X_REAL_IP' => 'not-an-ip']));
    }

    public function testCommandLineHasNoClientIp(): void
    {
        self::assertSame('', $this->ip('REMOTE_ADDR', [], [], 'cli'));
    }

    /**
     * setup:di:compile stores constructor defaults in generated/metadata, and it runs on the command line: a
     * default of PHP_SAPI would be stored as "cli" and every web request of a production shop would get no IP.
     */
    public function testSapiIsNotFixedWhenMagentoCompiles(): void
    {
        foreach ((new \ReflectionMethod(ClientIp::class, '__construct'))->getParameters() as $parameter) {
            if ($parameter->getName() === 'sapi') {
                self::assertTrue($parameter->isDefaultValueAvailable());
                self::assertFalse($parameter->isDefaultValueConstant(), 'the default must not be a constant');
                self::assertNull($parameter->getDefaultValue());

                return;
            }
        }
        self::fail('ClientIp has no $sapi argument');
    }

    /**
     * @param list<string> $trusted
     * @param array<string, string> $server
     */
    private function ip(string $source, array $trusted, array $server, string $sapi = 'fpm-fcgi'): string
    {
        $server += ['REMOTE_ADDR' => '192.0.2.10'];
        $request = $this->createStub(HttpRequest::class);
        $request->method('getServer')->willReturnCallback(
            static fn (string $name, mixed $default = null): mixed => $server[$name] ?? $default
        );
        $settings = $this->createStub(Settings::class);
        $settings->method('ipSource')->willReturn($source);
        $settings->method('trustedProxies')->willReturn($trusted);

        return (new ClientIp($request, $settings, $sapi))->get();
    }
}
