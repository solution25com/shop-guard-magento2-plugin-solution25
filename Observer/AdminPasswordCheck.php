<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Backend\Model\Auth\Session as AdminSession;
use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Framework\Exception\LocalizedException;
use Magento\User\Model\User;
use Solution25\Guard25\Passwords\LeakedPasswords;

/**
 * admin_user_authenticate_after: checks the administrator's password against data breaches after a
 * successful login. A leaked password locks the admin until it is changed; admin API tokens are refused.
 */
class AdminPasswordCheck implements ObserverInterface
{
    public function __construct(
        private readonly LeakedPasswords $leaked,
        private readonly AdminSession $session,
        private readonly State $appState
    ) {
    }

    public function execute(Observer $observer): void
    {
        $user = $observer->getEvent()->getData('user');
        $password = (string) $observer->getEvent()->getData('password');
        if (!$observer->getEvent()->getData('result') || !$user instanceof User || !$user->getId()) {
            return;
        }
        try {
            $this->leaked->evaluate(LeakedPasswords::ADMIN, (int) $user->getId(), (string) $user->getUserName(), (string) $user->getPassword(), $password);
            $flag = $this->leaked->mustChange((int) $user->getId()) ? $this->leaked->flag(LeakedPasswords::ADMIN, (int) $user->getId()) : null;
        } catch (\Throwable) {
            return;
        }
        if ($flag === null) {
            return;
        }
        if ($this->area() === Area::AREA_ADMINHTML) {
            $this->session->setGuard25LeakedPassword($flag['times_found']);

            return;
        }
        if (in_array($this->area(), [Area::AREA_WEBAPI_REST, Area::AREA_WEBAPI_SOAP, Area::AREA_GRAPHQL], true)) {
            throw new LocalizedException(__('This account is locked because its password appears in data breaches. Log in to the admin and set a new password.'));
        }
    }

    private function area(): string
    {
        try {
            return (string) $this->appState->getAreaCode();
        } catch (\Throwable) {
            return '';
        }
    }
}
