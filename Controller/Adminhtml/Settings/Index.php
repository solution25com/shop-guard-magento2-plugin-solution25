<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Settings;

use Solution25\Guard25\Controller\Adminhtml\AbstractPage;

class Index extends AbstractPage
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::settings';
    protected const MENU_ID = 'Solution25_Guard25::guard25_settings';
    protected const TITLE = 'guard25 Settings';
}
