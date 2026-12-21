<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Framework\DataObject;
use Magento\TwoFactorAuth\Api\UserConfigManagerInterface;
use Magento\TwoFactorAuth\Model\Provider\Engine\Google;
use Magento\User\Api\Data\UserInterface;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\TwoFactor\RecoveryCodes;
use Solution25\Guard25\TwoFactor\WrongCodes;

/**
 * Around Magento's authenticator-app check (admin login, admin REST token and setup): accepts a guard25
 * recovery code once the app is set up, counts wrong codes, and refuses codes while the account is paused.
 */
class TwoFactorVerifyPlugin
{
    public function __construct(
        private readonly RecoveryCodes $recoveryCodes,
        private readonly WrongCodes $wrongCodes,
        private readonly UserConfigManagerInterface $userConfig,
        private readonly EventLog $eventLog
    ) {
    }

    public function aroundVerify(Google $subject, callable $proceed, UserInterface $user, DataObject $request): bool
    {
        $userId = (int) $user->getId();
        if ($this->wrongCodes->isPaused($userId)) {
            return false;
        }
        if ($proceed($user, $request)) {
            $this->wrongCodes->clear($userId);

            return true;
        }
        $input = (string) $request->getData('tfa_code');
        $active = $this->isActive($userId);
        if ($active && RecoveryCodes::looksLikeCode($input)) {
            $left = $this->recoveryCodes->use($userId, $input);
            if ($left !== null) {
                $this->wrongCodes->clear($userId);
                $this->eventLog->log(
                    'twofa_recovery_used',
                    $left <= RecoveryCodes::LOW ? EventLog::HIGH : EventLog::MEDIUM,
                    (string) __('%1 logged in with a recovery code. %2 code(s) left.', $user->getUserName(), $left),
                    ['target' => (string) $user->getUserName(), 'count' => $left],
                    (string) $user->getUserName(),
                    $userId
                );

                return true;
            }
        }
        if ($active && trim($input) !== '') {
            $this->wrongCodes->record($user);
        }

        return false;
    }

    private function isActive(int $userId): bool
    {
        try {
            return $this->userConfig->isProviderConfigurationActive($userId, Google::CODE);
        } catch (\Throwable) {
            return false;
        }
    }
}
