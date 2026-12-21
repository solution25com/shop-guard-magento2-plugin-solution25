<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\BlockedIps;

use Solution25\Guard25\Controller\Adminhtml\AbstractPage;

class Index extends AbstractPage
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::blocked_ips';
    protected const MENU_ID = 'Solution25_Guard25::guard25_blocked_ips';
    protected const TITLE = 'Blocked IPs';
}
