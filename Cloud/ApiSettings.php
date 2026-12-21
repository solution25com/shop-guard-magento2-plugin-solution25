<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\State;

/**
 * Address and public key of the guard25 license service.
 *
 * Built in for production. In developer mode they can be overridden in app/etc/env.php
 * (guard25/api_url, guard25/api_public_key, guard25/portal_url), so a local backend can be used.
 */
class ApiSettings
{
    public const DEFAULT_API_URL = 'https://be25guard.solution25.com';
    public const DEFAULT_PUBLIC_KEY = 'atrqWkyJ3fJYpQ0b5bi/xuRWzyluoyoCCVps0aMjEpo=';
    public const PORTAL_URL = 'https://my.solution25.com/';

    public function __construct(
        private readonly DeploymentConfig $deploymentConfig,
        private readonly State $appState
    ) {
    }

    public function overridesAllowed(): bool
    {
        try {
            return $this->appState->getMode() === State::MODE_DEVELOPER;
        } catch (\Throwable) {
            return false;
        }
    }

    public function apiUrl(): string
    {
        return rtrim(trim($this->value('api_url', self::DEFAULT_API_URL)), '/');
    }

    public function publicKey(): string
    {
        return trim($this->value('api_public_key', self::DEFAULT_PUBLIC_KEY));
    }

    public function portalUrl(): string
    {
        $url = trim($this->value('portal_url', ''));

        return preg_match('#^https?://#', $url) === 1 ? $url : self::PORTAL_URL;
    }

    public function isConfigured(): bool
    {
        $key = base64_decode($this->publicKey(), true);

        return preg_match('#^https?://#', $this->apiUrl()) === 1
            && $key !== false
            && strlen($key) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES;
    }

    private function value(string $name, string $default): string
    {
        if (!$this->overridesAllowed()) {
            return $default;
        }
        try {
            $value = $this->deploymentConfig->get('guard25/' . $name);
        } catch (\Throwable) {
            return $default;
        }

        return is_string($value) && $value !== '' ? $value : $default;
    }
}
