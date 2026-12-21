<?php

declare(strict_types=1);

namespace Solution25\Guard25\Observer;

use Magento\Backend\Model\Auth\Session as AdminSession;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\App\ActionFlag;
use Magento\Framework\App\ActionInterface;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Framework\Message\ManagerInterface;
use Solution25\Guard25\Passwords\LeakedPasswords;

/**
 * controller_action_predispatch (admin): an administrator whose password is leaked only reaches
 * "Account Setting" (to change it), two-factor login and log out.
 */
class LeakedPasswordLock implements ObserverInterface
{
    private const ALLOWED = ['adminhtml_system_account_index', 'adminhtml_system_account_save', 'mui_index_render'];

    public function __construct(
        private readonly AdminSession $session,
        private readonly UrlInterface $url,
        private readonly ActionFlag $actionFlag,
        private readonly ManagerInterface $messages
    ) {
    }

    public function execute(Observer $observer): void
    {
        $count = (int) $this->session->getGuard25LeakedPassword();
        if ($count <= 0 || !$this->session->isLoggedIn()) {
            return;
        }
        $request = $observer->getEvent()->getData('request');
        $action = (string) $request->getFullActionName();
        if (str_starts_with($action, 'adminhtml_auth_') || str_starts_with($action, 'tfa_')) {
            return;
        }
        if (in_array($action, self::ALLOWED, true)) {
            if ($action === 'adminhtml_system_account_index') {
                $this->messages->addErrorMessage(LeakedPasswords::alertText($count) . ' ' . __('guard25 keeps the admin locked until you set a new password here.'));
            }

            return;
        }
        $this->actionFlag->set('', ActionInterface::FLAG_NO_DISPATCH, true);
        $this->actionFlag->set('', ActionInterface::FLAG_NO_POST_DISPATCH, true);
        $observer->getEvent()->getData('controller_action')->getResponse()->setRedirect($this->url->getUrl('adminhtml/system_account/index'));
    }
}
