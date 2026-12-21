<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Backend\Model\View\Result\RedirectFactory;
use Magento\Framework\Message\ManagerInterface;
use Magento\TwoFactorAuth\Controller\Adminhtml\Tfa\Reset;
use Solution25\Guard25\ConfigLock\ConfigLock;

/**
 * Magento's own "reset two-factor login" button on the admin user page is refused while the configuration
 * lock is on, like guard25's reset: a stolen admin session must not remove another admin's two-factor login.
 */
class TwoFactorResetLockPlugin
{
    public function __construct(
        private readonly ConfigLock $lock,
        private readonly ManagerInterface $messageManager,
        private readonly RedirectFactory $redirectFactory
    ) {
    }

    public function aroundExecute(Reset $subject, callable $proceed): mixed
    {
        $userId = (int) $subject->getRequest()->getParam('id');
        if (!$this->lock->refuse((string) __('remove two-factor login of an admin'), ['setting' => 'twofactorauth.reset', 'target' => (string) $userId])) {
            return $proceed();
        }
        $this->messageManager->addErrorMessage(ConfigLock::message());

        return $this->redirectFactory->create()->setPath('adminhtml/user/edit', ['user_id' => $userId]);
    }
}
