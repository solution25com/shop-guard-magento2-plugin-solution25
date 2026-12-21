<?php

declare(strict_types=1);

namespace Solution25\Guard25\TwoFactor;

use Magento\User\Api\Data\UserInterface;
use Solution25\Guard25\Cloud\StateStore;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\Blocker;

/**
 * Wrong two-factor codes: logged, counted towards IP blocking, and after ten for one account (from any
 * address or session) its codes are refused for 15 minutes. Magento's own retry limit is per session.
 */
class WrongCodes
{
    public const ACCOUNT_LIMIT = 10;
    public const PAUSE_SECONDS = 900;

    public function __construct(
        private readonly StateStore $state,
        private readonly EventLog $eventLog,
        private readonly Blocker $blocker
    ) {
    }

    public function isPaused(int $userId): bool
    {
        $entry = $this->state->get($this->key($userId));

        return (int) ($entry['paused_until'] ?? 0) > time();
    }

    public function record(UserInterface $user): void
    {
        $userId = (int) $user->getId();
        $username = (string) $user->getUserName();
        $this->eventLog->log(
            'twofa_failed',
            EventLog::LOW,
            (string) __('Wrong two-factor code for %1.', $username),
            ['target' => $username],
            $username,
            $userId
        );
        try {
            $this->blocker->recordFailure($username, 'two_factor');
        } catch (\Throwable) {
            // Counting must never break the login.
        }

        $entry = $this->state->get($this->key($userId));
        $now = time();
        if ((int) ($entry['first'] ?? 0) < $now - self::PAUSE_SECONDS) {
            $entry = ['first' => $now, 'count' => 0];
        }
        $entry['count'] = (int) ($entry['count'] ?? 0) + 1;
        if ($entry['count'] >= self::ACCOUNT_LIMIT && (int) ($entry['paused_until'] ?? 0) <= $now) {
            $entry['paused_until'] = $now + self::PAUSE_SECONDS;
            $this->eventLog->log(
                'twofa_paused',
                EventLog::HIGH,
                (string) __(
                    'Two-factor codes of %1 are refused for %2 minutes after %3 wrong codes. Someone who knows the password is guessing codes: change the password of this account now.',
                    $username,
                    (int) (self::PAUSE_SECONDS / 60),
                    $entry['count']
                ),
                ['target' => $username, 'count' => $entry['count']],
                $username,
                $userId
            );
        }
        $this->state->set($this->key($userId), $entry);
    }

    public function clear(int $userId): void
    {
        $this->state->delete($this->key($userId));
    }

    private function key(int $userId): string
    {
        return 'twofa_fails.' . $userId;
    }
}
