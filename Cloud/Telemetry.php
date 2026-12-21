<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\ProductMetadataInterface;
use Magento\Framework\Module\Manager as ModuleManager;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Usage data sent with the check-in, only with the administrator's consent.
 */
class Telemetry
{
    public function __construct(
        private readonly EventLog $eventLog,
        private readonly ModuleManager $moduleManager,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly ProductMetadataInterface $productMetadata
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function collect(): array
    {
        $telemetry = [
            'versions' => [
                'php' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION,
                'magento_edition' => substr(strtolower((string) $this->productMetadata->getEdition()), 0, 64),
            ],
            'protections' => $this->protectionsOn(),
            'counts' => [
                'failed_logins_7d' => max(0, $this->eventLog->countRecent('login_failed', 7 * 86400)),
                'blocked_ips_7d' => max(0, $this->eventLog->countRecent('ip_blocked', 7 * 86400)),
            ],
        ];
        $language = str_replace('_', '-', (string) $this->scopeConfig->getValue('general/locale/code'));
        if (preg_match('/^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/', $language) === 1 && strlen($language) <= 35) {
            $telemetry['language'] = $language;
        }

        return $telemetry;
    }

    /**
     * @return list<string>
     */
    public function protectionsOn(): array
    {
        $on = [
            'two_factor' => $this->moduleManager->isEnabled('Magento_TwoFactorAuth'),
        ];

        return array_keys(array_filter($on));
    }
}
