<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\License;

use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\Cloud\Cloud;

class Disconnect extends AbstractPost
{
    public function execute(): Redirect
    {
        if (($locked = $this->locked((string) __('disconnect the guard25 license'))) !== null) {
            return $locked;
        }
        $result = $this->cloud->disconnect($this->actor());
        if ($result['ok']) {
            $this->messageManager->addSuccessMessage(__('This shop was disconnected from its guard25 license. The free protections keep running: two-factor login, IP blocking, the firewall, the configuration lock, the activity log, the guessable password check and account notes.'));
        } else {
            $this->messageManager->addErrorMessage(Cloud::errorMessage((string) $result['error']));
        }

        return $this->backToLicense();
    }
}
