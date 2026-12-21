<?php

declare(strict_types=1);

namespace Solution25\Guard25\Audit;

use Magento\Framework\Encryption\EncryptorInterface;
use Magento\User\Model\User;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Firewall\IpReputation;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\ClientIp;

/**
 * Admin logins: success, failure, and logins from an address the account never used before.
 */
class AdminLogin
{
    private const KNOWN_IPS = 20;

    public function __construct(
        private readonly EventLog $eventLog,
        private readonly StateStore $store,
        private readonly EncryptorInterface $encryptor,
        private readonly ClientIp $clientIp,
        private readonly Blocker $blocker,
        private readonly IpReputation $reputation
    ) {
    }

    public function succeeded(User $user): void
    {
        $name = (string) $user->getUserName();
        $id = (int) $user->getId();
        $this->eventLog->log(
            'login_success',
            EventLog::INFO,
            (string) __('%1 logged in to the admin.', $name),
            ['target' => $name],
            $name,
            $id
        );

        try {
            $this->reputation->rememberAdmin($this->clientIp->get());
        } catch (\Throwable) {
            // Counting must never break a login.
        }
        $ip = $this->clientIp->get();
        if ($id === 0 || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return;
        }
        $key = 'known_ips.' . $id;
        $known = $this->store->get($key);
        $hash = substr($this->encryptor->hash($ip), 0, 16);
        $new = !isset($known[$hash]);
        $known = [$hash => time()] + array_filter($known, 'is_int');
        arsort($known);
        $this->store->set($key, array_slice($known, 0, self::KNOWN_IPS, true));
        if ($new && count($known) > 1) {
            $this->eventLog->log(
                'new_ip_login',
                EventLog::MEDIUM,
                (string) __('%1 logged in from a new IP address: %2.', $name, $ip),
                ['target' => $name],
                $name,
                $id
            );
        }
    }

    public function failed(string $username): void
    {
        $username = mb_substr(trim(preg_replace('/[\x00-\x1F\x7F]/', '', $username) ?? ''), 0, 64);
        $this->eventLog->log(
            'login_failed',
            EventLog::LOW,
            $username === ''
                ? (string) __('Failed admin login without a username.')
                : (string) __('Failed admin login as "%1".', $username),
            ['target' => $username],
            $username
        );
        try {
            $this->blocker->recordFailure($username, 'admin');
        } catch (\Throwable) {
            return; // Counting must never break the login page.
        }
    }
}
