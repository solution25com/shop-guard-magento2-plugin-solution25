<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\BlockedIps;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\ClientIp;
use Solution25\Guard25\IpBlocking\IpRange;
use Solution25\Guard25\IpBlocking\Settings;

class Block extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::blocked_ips';

    public function __construct(
        Context $context,
        private readonly Blocker $blocker,
        private readonly ClientIp $clientIp
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $ip = IpRange::normalize((string) $this->getRequest()->getParam('ip'));
        $duration = trim((string) $this->getRequest()->getParam('duration', '1440'));
        $minutes = ctype_digit($duration) ? (int) $duration : 1440;
        if (!array_key_exists($minutes, Settings::durationChoices())) {
            $minutes = 1440;
        }
        $reason = mb_substr(trim((string) $this->getRequest()->getParam('reason')), 0, 255);

        if ($ip === '') {
            $this->messageManager->addErrorMessage(__('That is not a valid IP address.'));
        } elseif ($this->blocker->isAllowlisted($ip)) {
            $this->messageManager->addErrorMessage(__('That IP address is on the allowlist. Remove it from the allowlist first.'));
        } elseif ($this->clientIp->get() === $ip) {
            $this->messageManager->addErrorMessage(__('That is your own IP address. Blocking it would lock you out.'));
        } elseif ($this->blocker->block($ip, $minutes, $reason, 'manual')) {
            $this->messageManager->addSuccessMessage(__('%1 is now blocked.', $ip));
        } else {
            $this->messageManager->addErrorMessage(__('The IP address could not be blocked. Please try again.'));
        }

        return $this->resultRedirectFactory->create()->setPath('guard25/blockedips/index');
    }
}
