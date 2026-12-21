<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

/**
 * Verifies the Ed25519-signed access token of the license service (v1.<payload>.<signature>).
 * A token issued for another product (guard25 for Shopware or WordPress, another plugin) is refused.
 */
class AccessToken
{
    private const VERSION = 'v1';
    private const STATUSES = ['active', 'grace'];

    /**
     * @return array{sid: string, st: string, pln: string, feat: list<string>, exp: int}|null
     */
    public static function verify(#[\SensitiveParameter] string $token, string $publicKey, string $instanceId, int $now): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3 || $parts[0] !== self::VERSION || $instanceId === '') {
            return null;
        }
        $key = base64_decode($publicKey, true);
        $signature = self::base64Url($parts[2]);
        $json = self::base64Url($parts[1]);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $signature === null
            || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES || $json === null) {
            return null;
        }
        try {
            $valid = sodium_crypto_sign_verify_detached($signature, $parts[0] . '.' . $parts[1], $key);
        } catch (\Throwable) {
            $valid = false;
        }
        if (!$valid) {
            return null;
        }
        $payload = json_decode($json, true);
        if (!is_array($payload) || ($payload['v'] ?? null) !== 1 || ($payload['prd'] ?? null) !== Cloud::PRODUCT
            || !is_string($payload['sid'] ?? null)
            || !hash_equals($instanceId, $payload['sid']) || !is_int($payload['exp'] ?? null) || $payload['exp'] <= $now
            || !in_array($payload['st'] ?? null, self::STATUSES, true) || !is_string($payload['pln'] ?? null)
            || preg_match('/^[a-z][a-z0-9_-]{0,31}$/', $payload['pln']) !== 1 || !is_array($payload['feat'] ?? null)) {
            return null;
        }

        return [
            'sid' => $payload['sid'],
            'st' => $payload['st'],
            'pln' => $payload['pln'],
            'feat' => array_values(array_filter($payload['feat'], 'is_string')),
            'exp' => $payload['exp'],
        ];
    }

    public static function base64Url(string $part): ?string
    {
        if ($part === '' || preg_match('/^[A-Za-z0-9_-]+$/', $part) !== 1) {
            return null;
        }
        $raw = base64_decode(strtr($part, '-_', '+/') . str_repeat('=', (4 - strlen($part) % 4) % 4), true);

        return $raw === false ? null : $raw;
    }
}
