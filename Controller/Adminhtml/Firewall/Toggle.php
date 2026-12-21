<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Firewall;

use Solution25\Guard25\ConfigLock\ConfigLock;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\Cloud\Rules;
use Solution25\Guard25\Firewall\EarlyFirewall;

/**
 * Switches the firewall before Magento on or off (POST state=on|off).
 */
class Toggle extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::firewall';

    public function __construct(
        Context $context,
        private readonly EarlyFirewall $firewall,
        private readonly Rules $rules,
        private readonly ConfigLock $lock
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $state = $this->getRequest()->getParam('state');
        if ($state !== 'on' && $state !== 'off') {
            $this->messageManager->addErrorMessage(__('Nothing was changed: the request did not say whether to switch on or off.'));
        } elseif ($state === 'on') {
            $this->rules->sync();
            $error = $this->firewall->enable();
            if ($error !== null) {
                $this->messageManager->addErrorMessage($error);
            } else {
                $this->messageManager->addSuccessMessage(__('The firewall before Magento is switched on. It starts within 5 minutes.'));
            }
        } elseif ($this->lock->refuse((string) __('switch the firewall before Magento off'), ['setting' => 'guard25.firewall'])) {
            $this->messageManager->addErrorMessage(ConfigLock::message());
        } else {
            $this->firewall->disable();
            $this->messageManager->addSuccessMessage(__('The firewall before Magento is switched off. The firewall inside Magento keeps working.'));
        }

        return $this->resultRedirectFactory->create()->setPath('guard25/firewall/index');
    }
}
