<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Cloud;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\ApiSettings;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\InstallationId;
use Solution25\Guard25\Cloud\Rules;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Cloud\StateStore;

class RulesTest extends TestCase
{
    private string $secret;

    private function rules(string $publicKey, ?array $stored = null): Rules
    {
        $settings = $this->createStub(ApiSettings::class);
        $settings->method('publicKey')->willReturn(base64_encode($publicKey));
        $installation = $this->createStub(InstallationId::class);
        $installation->method('instanceId')->willReturn('site-1');
        $cloud = $this->createStub(Cloud::class);
        $cloud->method('has')->willReturn(true);
        $cloud->method('entitled')->willReturn(true);
        $store = $this->createStub(StateStore::class);
        $store->method('get')->willReturn($stored ?? []);

        return new Rules($cloud, $this->createStub(Services::class), $store, $settings, $installation);
    }

    /**
     * @return array{0: string, 1: string}
     */
    private function sign(array $document, ?string $secret = null): array
    {
        $bundle = rtrim(strtr(base64_encode((string) json_encode($document)), '+/', '-_'), '=');
        $signature = sodium_crypto_sign_detached(Rules::SIGNING_PREFIX . $bundle, $secret ?? $this->secret);

        return [$bundle, rtrim(strtr(base64_encode($signature), '+/', '-_'), '=')];
    }

    private function document(array $changes = []): array
    {
        return $changes + [
            'v' => 1,
            'version' => '2026.12.11',
            'sid' => 'site-1',
            'iat' => time(),
            'exp' => time() + 86400,
            'malware' => ['rules' => [['id' => 'x', 'pattern' => '/eval\(base64_decode/i']], 'dangerousFunctions' => ['eval', 'bad name']],
            'probes' => ['paths' => ['secret_files' => '#^/\.env#i', 'Bad-Name' => '#x#', 'broken' => '#(#'], 'userAgents' => '#sqlmap#i'],
        ];
    }

    public function testValidBundleIsAccepted(): void
    {
        $pair = sodium_crypto_sign_keypair();
        $this->secret = sodium_crypto_sign_secretkey($pair);
        [$bundle, $signature] = $this->sign($this->document());
        $rules = $this->rules(sodium_crypto_sign_publickey($pair), ['bundle' => $bundle, 'signature' => $signature]);

        $this->assertSame('2026.12.11', $rules->version());
        $this->assertSame(['paths' => ['secret_files' => '#^/\.env#i'], 'user_agents' => '#sqlmap#i'], $rules->probes());
    }

    public function testTamperedForeignOrExpiredBundlesAreRefused(): void
    {
        $pair = sodium_crypto_sign_keypair();
        $this->secret = sodium_crypto_sign_secretkey($pair);
        $rules = $this->rules(sodium_crypto_sign_publickey($pair));

        [$bundle, $signature] = $this->sign($this->document());
        $this->assertNotNull($rules->verify($bundle, $signature));
        [$other] = $this->sign($this->document(['version' => 'evil']));
        $this->assertNull($rules->verify($other, $signature), 'signature of another bundle');
        [$bundle, $signature] = $this->sign($this->document(), sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair()));
        $this->assertNull($rules->verify($bundle, $signature), 'signed with another key');
        [$bundle, $signature] = $this->sign($this->document(['sid' => 'site-2']));
        $this->assertNull($rules->verify($bundle, $signature), 'another installation');
        [$bundle, $signature] = $this->sign($this->document(['exp' => time() - 1]));
        $this->assertNull($rules->verify($bundle, $signature), 'expired');
        [$bundle, $signature] = $this->sign($this->document(['v' => 2]));
        $this->assertNull($rules->verify($bundle, $signature), 'unknown format');
        $this->assertNull($rules->verify('', ''), 'empty');
        $this->assertSame('', $this->rules(sodium_crypto_sign_publickey($pair), ['bundle' => 'x', 'signature' => 'y'])->version());
    }
}
