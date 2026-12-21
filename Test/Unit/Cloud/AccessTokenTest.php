<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Cloud;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\AccessToken;

class AccessTokenTest extends TestCase
{
    private const INSTANCE = 'abc-123';

    private string $secret;
    private string $public;

    protected function setUp(): void
    {
        $pair = sodium_crypto_sign_keypair();
        $this->secret = sodium_crypto_sign_secretkey($pair);
        $this->public = base64_encode(sodium_crypto_sign_publickey($pair));
    }

    public function testValidTokenVerifies(): void
    {
        $payload = AccessToken::verify($this->token([]), $this->public, self::INSTANCE, 1000);

        self::assertNotNull($payload);
        self::assertSame('premium', $payload['pln']);
        self::assertSame(['firewall'], $payload['feat']);
    }

    public function testExpiredTokenIsRefused(): void
    {
        self::assertNull(AccessToken::verify($this->token(['exp' => 999]), $this->public, self::INSTANCE, 1000));
    }

    public function testTokenOfAnotherShopIsRefused(): void
    {
        self::assertNull(AccessToken::verify($this->token(['sid' => 'other']), $this->public, self::INSTANCE, 1000));
    }

    public function testTokenOfAnotherProductIsRefused(): void
    {
        self::assertNull(AccessToken::verify($this->token(['prd' => 'guard25-shopware']), $this->public, self::INSTANCE, 1000));
        self::assertNull(AccessToken::verify($this->token(['prd' => null]), $this->public, self::INSTANCE, 1000));
    }

    public function testGeneratedPlanIdIsAccepted(): void
    {
        $payload = AccessToken::verify($this->token(['pln' => 'plan_7k2m9q4x8vzt']), $this->public, self::INSTANCE, 1000);

        self::assertSame('plan_7k2m9q4x8vzt', $payload['pln'] ?? null);
    }

    public function testTamperedPayloadIsRefused(): void
    {
        [$version, , $signature] = explode('.', $this->token([]));
        $forged = self::encode((string) json_encode($this->payload(['pln' => 'premium', 'feat' => ['firewall', 'cloud_check']])));

        self::assertNull(AccessToken::verify($version . '.' . $forged . '.' . $signature, $this->public, self::INSTANCE, 1000));
    }

    public function testOtherKeyIsRefused(): void
    {
        $other = base64_encode(sodium_crypto_sign_publickey(sodium_crypto_sign_keypair()));

        self::assertNull(AccessToken::verify($this->token([]), $other, self::INSTANCE, 1000));
    }

    public function testUnusableStateIsRefused(): void
    {
        self::assertNull(AccessToken::verify($this->token(['st' => 'inactive']), $this->public, self::INSTANCE, 1000));
    }

    public function testGarbageIsRefused(): void
    {
        foreach (['', 'v1', 'v1.a.b', 'v2.' . substr($this->token([]), 3)] as $token) {
            self::assertNull(AccessToken::verify($token, $this->public, self::INSTANCE, 1000));
        }
    }

    /**
     * @param array<string, mixed> $override
     * @return array<string, mixed>
     */
    private function payload(array $override): array
    {
        return $override + ['v' => 1, 'prd' => 'guard25-magento', 'sid' => self::INSTANCE, 'st' => 'active', 'pln' => 'premium', 'feat' => ['firewall'], 'exp' => 5000];
    }

    /**
     * @param array<string, mixed> $override
     */
    private function token(array $override): string
    {
        $body = self::encode((string) json_encode($this->payload($override)));
        $signature = sodium_crypto_sign_detached('v1.' . $body, $this->secret);

        return 'v1.' . $body . '.' . self::encode($signature);
    }

    private static function encode(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
