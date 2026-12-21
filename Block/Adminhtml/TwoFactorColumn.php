<?php

declare(strict_types=1);

namespace Solution25\Guard25\Block\Adminhtml;

use Magento\Backend\Block\Context;
use Magento\Backend\Block\Widget\Grid\Column\Renderer\AbstractRenderer;
use Magento\Framework\DataObject;
use Solution25\Guard25\TwoFactor\Status;

/**
 * "2FA" column on System → Permissions → All Users.
 */
class TwoFactorColumn extends AbstractRenderer
{
    /** @var array<int, string>|null */
    private ?array $statuses = null;

    public function __construct(Context $context, private readonly Status $status, array $data = [])
    {
        parent::__construct($context, $data);
    }

    public function render(DataObject $row): string
    {
        if ($this->statuses === null) {
            $this->statuses = [];
            try {
                foreach ($this->status->users() as $user) {
                    $this->statuses[$user['user_id']] = $user['status'];
                }
            } catch (\Throwable) {
                $this->statuses = [];
            }
        }
        $label = match ($this->statuses[(int) $row->getData('user_id')] ?? 'off') {
            'on' => __('On'),
            'not_set_up' => __('Not set up'),
            default => __('Off'),
        };

        return $this->escapeHtml((string) $label);
    }
}
