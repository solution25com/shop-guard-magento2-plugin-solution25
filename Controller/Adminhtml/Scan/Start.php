<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Scan;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Json;
use Magento\Framework\Controller\ResultFactory;
use Solution25\Guard25\Scan\Scanner;

/**
 * Starts a scan (POST type=full|quick) and runs its first seconds. The page then asks for one step after the other.
 */
class Start extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::scan';

    public function __construct(Context $context, private readonly Scanner $scanner)
    {
        parent::__construct($context);
    }

    public function execute(): Json
    {
        // A step runs for several seconds: release the admin session so other admin pages do not wait for it.
        $this->_session->writeClose();
        /** @var Json $result */
        $result = $this->resultFactory->create(ResultFactory::TYPE_JSON);
        if (!$this->scanner->available()) {
            return $result->setHttpResponseCode(403)->setData(['error' => (string) __('The security scan is not in your plan.')]);
        }
        $this->scanner->start($this->getRequest()->getParam('type') === 'quick' ? 'quick' : 'full', 'admin');

        return $result->setData($this->scanner->step(8));
    }
}
