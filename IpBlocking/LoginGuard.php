<?php

declare(strict_types=1);

namespace Solution25\Guard25\IpBlocking;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Magento\Framework\Exception\AuthenticationException;
use Magento\Framework\Exception\EmailNotConfirmedException;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Shared by the customer and admin-API login plugins: refuses blocked addresses before the password is
 * checked, and counts failed logins.
 */
class LoginGuard
{
    /**
     * A login can pass two plugins (token service, then AccountManagement); count it once. The flags are
     * per login, so several logins in one request (e.g. a GraphQL batch) are each counted.
     */
    private bool $recorded = false;

    private bool $open = false;

    public function __construct(
        private readonly Blocker $blocker,
        private readonly EventLog $eventLog,
        private readonly State $appState
    ) {
    }

    /**
     * @throws AuthenticationException When the visitor's address is blocked.
     */
    public function refuseBlocked(): void
    {
        if (!$this->open) {
            $this->open = true;
            $this->recorded = false;
        }
        $block = $this->blocker->currentBlock();
        if ($block === null) {
            return;
        }
        $this->blocker->addHit((string) $block['ip']);

        throw new AuthenticationException(__($this->blocker->message($block)));
    }

    public function failed(\Throwable $exception, string $username, string $who): void
    {
        $this->open = false;
        if ($this->recorded) {
            return;
        }
        try {
            $this->recordFailure($exception, $username, $who);
        } catch (\Throwable) {
            return;
        }
    }

    /**
     * Ends the login. A successful login does not clear the failure counter (see Blocker::recordFailure).
     */
    public function succeeded(): void
    {
        $this->open = false;
    }

    private function recordFailure(\Throwable $exception, string $username, string $who): void
    {
        if (!$exception instanceof AuthenticationException || $exception instanceof EmailNotConfirmedException) {
            return; // Not a wrong password, or the right one for an account that is not confirmed yet.
        }
        $this->recorded = true;
        $username = mb_substr(trim(preg_replace('/[\x00-\x1F\x7F]/', '', $username) ?? ''), 0, 128);
        $channel = $this->channel($who);
        $this->eventLog->log(
            'login_failed',
            EventLog::LOW,
            $who === 'customer'
                ? (string) __('Failed customer login as "%1" (%2).', $username, $channel)
                : (string) __('Failed admin API login as "%1".', $username),
            ['target' => $username, 'source' => $channel, 'role' => $who === 'customer' ? 'customer' : 'admin'],
            $username
        );
        $this->blocker->recordFailure($username, $channel);
    }

    private function channel(string $who): string
    {
        try {
            $area = $this->appState->getAreaCode();
        } catch (\Throwable) {
            $area = '';
        }

        return match ($area) {
            Area::AREA_WEBAPI_REST, Area::AREA_WEBAPI_SOAP => 'api',
            Area::AREA_GRAPHQL => 'graphql',
            Area::AREA_FRONTEND => 'storefront',
            default => $who === 'customer' ? 'storefront' : 'admin',
        };
    }
}
