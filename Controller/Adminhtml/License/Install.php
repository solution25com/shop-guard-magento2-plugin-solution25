<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\License;

use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\Cloud\Cloud;

class Install extends AbstractPost
{
    public function execute(): Redirect
    {
        if (($locked = $this->locked((string) __('install another guard25 license'))) !== null) {
            return $locked;
        }
        $form = (string) $this->getRequest()->getParam('form') === 'g25-change' ? 'g25-change' : 'g25-install';
        if ((string) $this->getRequest()->getParam('consent') !== '1') {
            $this->_session->setData('guard25_form_error', [
                'form' => $form,
                'message' => (string) __('Agree to the data sent to install the license.'),
            ]);

            return $this->backToLicense($form);
        }
        $result = $this->cloud->connect((string) $this->getRequest()->getParam('license_key'), true, $this->actor());
        if (!$result['ok']) {
            $this->_session->setData('guard25_form_error', [
                'form' => $form,
                'message' => (string) Cloud::errorMessage((string) $result['error']),
            ]);

            return $this->backToLicense($form);
        }
        $this->cloud->checkIn();
        $this->services->refreshStatus();
        $this->messageManager->addSuccessMessage(__('The guard25 license is installed.'));

        return $this->backToLicense();
    }
}
