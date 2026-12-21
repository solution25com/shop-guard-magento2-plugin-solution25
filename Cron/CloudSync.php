<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cron;

use Psr\Log\LoggerInterface;
use Solution25\Guard25\Cloud\Rules;
use Solution25\Guard25\Firewall\EarlyFirewall;
use Solution25\Guard25\Firewall\IpReputation;

/**
 * Every 10 minutes: detection rules (refreshed every 6 hours), the IP reputation list, the firewall's
 * log into the activity log, and the config of the firewall before Magento.
 */
class CloudSync
{
    public function __construct(
        private readonly Rules $rules,
        private readonly IpReputation $reputation,
        private readonly EarlyFirewall $firewall,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(): void
    {
        foreach ([
            'rules' => fn () => $this->rules->sync(),
            'ip_reputation' => fn () => $this->reputation->sync(),
            'firewall_log' => fn () => $this->firewall->importLog(),
            'firewall_config' => fn () => $this->firewall->refresh(),
        ] as $step => $run) {
            try {
                $run();
            } catch (\Throwable $exception) {
                $this->logger->warning('guard25: ' . $step . ' failed', ['exception' => $exception->getMessage()]);
            }
        }
    }
}
