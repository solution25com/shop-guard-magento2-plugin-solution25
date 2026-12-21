<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultFactory;
use Magento\Framework\View\Result\Page;

/**
 * A guard25 admin screen: active menu item and title.
 */
abstract class AbstractPage extends Action implements HttpGetActionInterface
{
    protected const MENU_ID = 'Solution25_Guard25::guard25_dashboard';
    protected const TITLE = 'guard25';

    public function execute(): Page
    {
        /** @var Page $page */
        $page = $this->resultFactory->create(ResultFactory::TYPE_PAGE);
        $page->setActiveMenu(static::MENU_ID);
        $page->getConfig()->getTitle()->prepend(__(static::TITLE));

        return $page;
    }
}
