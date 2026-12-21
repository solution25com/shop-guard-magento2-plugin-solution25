<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Dashboard;

use Solution25\Guard25\Controller\Adminhtml\AbstractPage;

class Index extends AbstractPage
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::dashboard';
    protected const MENU_ID = 'Solution25_Guard25::guard25_dashboard';
    protected const TITLE = 'guard25';
}
