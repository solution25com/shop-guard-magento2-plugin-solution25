<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\License;

use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\Cloud\Cloud;

class Check extends AbstractPost
{
    public function execute(): Redirect
    {
        if (!$this->cloud->isConnected()) {
            return $this->backToLicense();
        }
        $state = $this->cloud->checkIn((string) $this->getRequest()->getParam('reconnect') === '1');
        if ($this->cloud->isLicensed()) {
            $this->services->refreshStatus();
        }
        $license = $this->cloud->license();
        if (in_array($state, Cloud::USABLE, true)) {
            if ($license['error'] === '') {
                $this->messageManager->addSuccessMessage(__('License checked.'));
            }
        } else {
            $this->messageManager->addWarningMessage(
                $license['error'] !== '' ? Cloud::errorMessage($license['error']) : __('The license is not active.')
            );
        }

        return $this->backToLicense();
    }
}
