<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\BlockedIps;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\IpBlocking\Blocker;

class Unblock extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::blocked_ips';

    public function __construct(Context $context, private readonly Blocker $blocker)
    {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $ips = $this->getRequest()->getParam('ips', []);
        $ips = is_array($ips) ? array_slice(array_filter($ips, 'is_string'), 0, 500) : [];
        $count = 0;
        foreach ($ips as $ip) {
            if ($this->blocker->unblock($ip)) {
                ++$count;
            }
        }
        if ($count > 0) {
            $this->messageManager->addSuccessMessage(__('%1 IP address(es) unblocked.', $count));
        } else {
            $this->messageManager->addNoticeMessage(__('Select the IP addresses to unblock.'));
        }
        $view = $this->getRequest()->getParam('view') === 'attempts' ? ['view' => 'attempts'] : [];

        return $this->resultRedirectFactory->create()->setPath('guard25/blockedips/index', ['_query' => $view]);
    }
}
