<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Backend\Model\Auth\Session as AdminSession;
use Magento\User\Model\User;
use Solution25\Guard25\Passwords\LeakedPasswords;

/**
 * Clears the leaked-password lock once an administrator's password was replaced (the check itself is in
 * AdminPasswordCheckPlugin).
 */
class AdminPasswordPlugin
{
    public const CHANGED = 'guard25_password_changed';

    public function __construct(
        private readonly LeakedPasswords $leaked,
        private readonly AdminSession $session
    ) {
    }

    public function afterAfterSave(User $subject, mixed $result): mixed
    {
        if ($subject->getData(self::CHANGED) && $subject->getId()) {
            $subject->unsetData(self::CHANGED);
            try {
                $this->leaked->passwordChanged(LeakedPasswords::ADMIN, (int) $subject->getId(), (string) $subject->getUserName());
                if ($this->session->isLoggedIn() && (int) $this->session->getUser()->getId() === (int) $subject->getId()) {
                    $this->session->unsGuard25LeakedPassword();
                }
            } catch (\Throwable) {
                // Never break saving a user.
            }
        }

        return $result;
    }
}
