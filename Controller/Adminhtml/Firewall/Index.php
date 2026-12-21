<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Firewall;

use Solution25\Guard25\Controller\Adminhtml\AbstractPage;

class Index extends AbstractPage
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::firewall';
    protected const MENU_ID = 'Solution25_Guard25::guard25_firewall';
    protected const TITLE = 'Firewall before Magento';
}
