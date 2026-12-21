<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\UrlInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\Cloud\Cloud;

/**
 * Plan of this shop for the guard25 screens, and the "not in your plan" card body.
 */
class Plan implements ArgumentInterface
{
    public function __construct(
        private readonly Cloud $cloud,
        private readonly UrlInterface $url
    ) {
    }

    public function has(string $feature): bool
    {
        return $this->cloud->has($feature);
    }

    public function isLicensed(): bool
    {
        return $this->cloud->isLicensed();
    }

    public function label(): string
    {
        $license = $this->cloud->license();
        if (!$license['active']) {
            return $this->cloud->planLabel('none');
        }

        return $license['plan_name'] !== '' ? (string) $license['plan_name'] : $this->cloud->planLabel((string) $license['plan']);
    }

    public function licenseUrl(): string
    {
        return $this->url->getUrl('guard25/license/index');
    }

    public function plansUrl(): string
    {
        return $this->cloud->registrationLink($this->licenseUrl());
    }
}
