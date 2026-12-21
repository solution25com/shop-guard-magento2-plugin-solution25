<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\TwoFactor;

use Solution25\Guard25\Controller\Adminhtml\AbstractPage;

class Index extends AbstractPage
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::two_factor';
    protected const MENU_ID = 'Solution25_Guard25::guard25_two_factor';
    protected const TITLE = 'Two-factor login';
}
