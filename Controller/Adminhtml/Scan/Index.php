<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Scan;

use Solution25\Guard25\Controller\Adminhtml\AbstractPage;

class Index extends AbstractPage
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::scan';
    protected const MENU_ID = 'Solution25_Guard25::guard25_scan';
    protected const TITLE = 'Security scan';
}
