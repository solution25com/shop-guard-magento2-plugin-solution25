<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Scan;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Scan\Findings;

/**
 * Ignores a finding (or marks a file change as reviewed), or brings an ignored one back (POST id, ignore=1|0).
 */
class Ignore extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::scan';

    public function __construct(
        Context $context,
        private readonly Findings $findings,
        private readonly EventLog $eventLog
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $id = (int) $this->getRequest()->getParam('id');
        $raw = (string) $this->getRequest()->getParam('ignore');
        $ignore = $raw === '1';
        // Only the two values the buttons send; anything else changes nothing.
        $finding = in_array($raw, ['0', '1'], true) ? $this->findings->get($id) : null;
        if ($finding !== null && $this->findings->setIgnored($id, $ignore)) {
            $this->eventLog->log(
                $ignore ? 'scan_finding_ignored' : 'scan_finding_restored',
                $ignore ? EventLog::MEDIUM : EventLog::INFO,
                $ignore
                    ? (string) __('Scan finding ignored: %1 (%2).', $finding['title'], $finding['item'])
                    : (string) __('Ignored scan finding shown again: %1 (%2).', $finding['title'], $finding['item']),
                ['item' => (string) $finding['item'], 'severity' => (string) $finding['severity']]
            );
            $this->messageManager->addSuccessMessage($ignore
                ? ($finding['check_id'] === 'files' ? __('Marked as reviewed.') : __('The problem is ignored. You find it under "Ignored".'))
                : __('The problem is shown again.'));
        } else {
            $this->messageManager->addErrorMessage(__('This problem no longer exists or was already changed.'));
        }

        return $this->resultRedirectFactory->create()->setPath('guard25/scan/index', $ignore ? [] : ['show' => 'ignored']);
    }
}
