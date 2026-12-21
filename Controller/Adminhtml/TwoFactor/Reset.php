<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\TwoFactor;

use Solution25\Guard25\ConfigLock\ConfigLock;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\TwoFactor\Status;

/**
 * Removes two-factor login from an admin account: it is set up again at the next login.
 */
class Reset extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::two_factor';

    public function __construct(Context $context, private readonly Status $status, private readonly ConfigLock $lock)
    {
        parent::__construct($context);
    }

    protected function _isAllowed(): bool
    {
        return parent::_isAllowed() && $this->_authorization->isAllowed('Magento_User::acl_users');
    }

    public function execute(): Redirect
    {
        $redirect = $this->resultRedirectFactory->create()->setPath('guard25/twofactor/index');
        $user = $this->status->user((int) $this->getRequest()->getParam('user_id'));
        if ($user !== null && $this->lock->refuse((string) __('remove the two-factor login of %1', $user['username']), ['target' => $user['username']])) {
            $this->messageManager->addErrorMessage(ConfigLock::message());
        } elseif ($user === null) {
            $this->messageManager->addErrorMessage(__('That admin account does not exist.'));
        } elseif ($this->status->reset($user['user_id'], $user['username'], 'admin')) {
            $this->messageManager->addSuccessMessage(__('Two-factor login of %1 was removed. The account sets it up again at its next login.', $user['username']));
        } else {
            $this->messageManager->addErrorMessage(__("Magento's two-factor login module is switched off."));
        }

        return $redirect;
    }
}
