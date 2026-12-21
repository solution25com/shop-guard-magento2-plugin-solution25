<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Solution25\Guard25\Support\Quiet;

/**
 * Detection rules from guard25 cloud (POST /v1/rules): probe paths and scanner user agents for the firewall.
 * The malware scan runs on guard25 cloud (Scan\CloudFileScan), so no malware rules reach the shop. The bundle is
 * signed with the guard25 key (Ed25519, like the access token), bound to this installation and valid for 30 days;
 * an unsigned, foreign or expired bundle is never used.
 */
class Rules
{
    public const STATE_KEY = 'rules';
    public const SIGNING_PREFIX = 'rules.v1.';
    private const REFRESH_SECONDS = 21600;
    private const MAX_BUNDLE_BYTES = 1048576;

    /** @var array<string, mixed>|false|null */
    private array|false|null $document = null;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services,
        private readonly StateStore $state,
        private readonly ApiSettings $apiSettings,
        private readonly InstallationId $installationId
    ) {
    }

    /**
     * Fetches a new bundle when the stored one is older than six hours (or always with $force).
     *
     * @return string updated, unchanged, skipped or failed
     */
    public function sync(bool $force = false): string
    {
        if (!$this->cloud->entitled('firewall')) {
            return 'skipped';
        }
        $stored = $this->state->get(self::STATE_KEY);
        if (!$force && $this->document() !== null && time() - (int) ($stored['synced_at'] ?? 0) < self::REFRESH_SECONDS) {
            return 'unchanged';
        }
        $response = $this->services->call(null, '/v1/rules', []);
        if ($response['status'] !== 200) {
            $this->services->failed('firewall', $response);

            return 'failed';
        }
        $bundle = (string) ($response['body']['bundle'] ?? '');
        $signature = (string) ($response['body']['signature'] ?? '');
        if ($this->verify($bundle, $signature) === null) {
            $this->services->failed('firewall', ['status' => 200, 'body' => ['error' => ['code' => 'bad_signature']]]);

            return 'failed';
        }
        $this->services->succeeded('firewall');
        $previous = (string) ($stored['version'] ?? '');
        $this->document = null;
        $document = $this->verify($bundle, $signature) ?? [];
        $this->state->set(self::STATE_KEY, [
            'bundle' => $bundle,
            'signature' => $signature,
            'version' => (string) ($document['version'] ?? ''),
            'synced_at' => time(),
        ]);

        return $previous === (string) ($document['version'] ?? '') ? 'unchanged' : 'updated';
    }

    /**
     * The verified rules document, or null without a valid bundle.
     *
     * @return array<string, mixed>|null
     */
    public function document(): ?array
    {
        if ($this->document === null) {
            $stored = $this->state->get(self::STATE_KEY);
            $this->document = $this->verify((string) ($stored['bundle'] ?? ''), (string) ($stored['signature'] ?? '')) ?? false;
        }

        return $this->document === false ? null : $this->document;
    }

    public function version(): string
    {
        return (string) ($this->document()['version'] ?? '');
    }

    public function syncedAt(): int
    {
        return (int) ($this->state->get(self::STATE_KEY)['synced_at'] ?? 0);
    }

    /**
     * Probe paths (name => regex) and the scanner user-agent regex. Only regexes that compile are kept.
     *
     * @return array{paths: array<string, string>, user_agents: string}
     */
    public function probes(): array
    {
        $probes = $this->cloud->entitled('firewall') ? ($this->document()['probes'] ?? null) : null;
        $paths = [];
        foreach (is_array($probes) && is_array($probes['paths'] ?? null) ? $probes['paths'] : [] as $name => $regex) {
            if (is_string($name) && preg_match('/^[a-z0-9_]{1,40}$/', $name) === 1 && self::compiles($regex)) {
                $paths[$name] = $regex;
            }
        }
        $agents = is_array($probes) ? ($probes['userAgents'] ?? '') : '';

        return ['paths' => $paths, 'user_agents' => self::compiles($agents) ? $agents : ''];
    }

    /**
     * @return array<string, mixed>|null
     */
    public function verify(string $bundle, string $signature): ?array
    {
        if ($bundle === '' || strlen($bundle) > self::MAX_BUNDLE_BYTES || preg_match('/^[A-Za-z0-9_-]+$/', $bundle) !== 1) {
            return null;
        }
        $key = base64_decode($this->apiSettings->publicKey(), true);
        $sig = AccessToken::base64Url($signature);
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || $sig === null || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return null;
        }
        try {
            if (!sodium_crypto_sign_verify_detached($sig, self::SIGNING_PREFIX . $bundle, $key)) {
                return null;
            }
        } catch (\Throwable) {
            return null;
        }
        $json = AccessToken::base64Url($bundle);
        $document = $json === null ? null : json_decode($json, true);
        if (!is_array($document) || ($document['v'] ?? null) !== 1 || (int) ($document['exp'] ?? 0) < time()) {
            return null;
        }
        $instanceId = (string) ($this->installationId->instanceId() ?? '');
        if ($instanceId === '' || !hash_equals($instanceId, (string) ($document['sid'] ?? ''))) {
            return null;
        }

        return $document;
    }

    private static function compiles(mixed $regex): bool
    {
        return is_string($regex) && $regex !== '' && strlen($regex) <= 4000 && Quiet::call(static fn () => preg_match($regex, '')) !== false;
    }
}
