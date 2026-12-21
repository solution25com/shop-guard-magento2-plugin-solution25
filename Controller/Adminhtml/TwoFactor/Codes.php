<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\TwoFactor;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\TwoFactor\RecoveryCodes;
use Solution25\Guard25\TwoFactor\Status;
use Solution25\Guard25\ViewModel\TwoFactor;

/**
 * Creates a new set of recovery codes for the logged-in admin (replaces the old set).
 */
class Codes extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::two_factor';

    public function __construct(
        Context $context,
        private readonly Status $status,
        private readonly RecoveryCodes $recoveryCodes,
        private readonly EventLog $eventLog
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $redirect = $this->resultRedirectFactory->create()->setPath('guard25/twofactor/index');
        $user = $this->_auth->getUser();
        $me = $user ? $this->status->user((int) $user->getId()) : null;
        if ($me === null || $me['status'] !== 'on') {
            $this->messageManager->addErrorMessage(__('Set up two-factor login first. Recovery codes only work with it.'));

            return $redirect;
        }
        $codes = $this->recoveryCodes->generate($me['user_id']);
        $this->_session->setData(TwoFactor::SESSION_CODES, $codes);
        $this->eventLog->log(
            'twofa_codes_created',
            EventLog::MEDIUM,
            (string) __('%1 created new recovery codes. The old codes no longer work.', $me['username']),
            ['target' => $me['username']]
        );

        return $redirect;
    }
}
