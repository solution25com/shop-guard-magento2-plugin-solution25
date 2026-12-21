<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\UrlInterface;
use Magento\Store\Model\StoreManagerInterface;

/**
 * Identifies this shop at the license service: a random installation ID plus a hash of the shop's host,
 * so a copy of the shop or a domain change counts as another shop.
 */
class InstallationId
{
    private const STATE_KEY = 'install_id';

    public function __construct(
        private readonly StateStore $store,
        private readonly StoreManagerInterface $storeManager
    ) {
    }

    public function installId(): string
    {
        $id = (string) ($this->store->get(self::STATE_KEY)['id'] ?? '');
        if (preg_match('/^[A-Za-z0-9]{32}$/', $id) !== 1) {
            $id = bin2hex(random_bytes(16));
            $this->store->set(self::STATE_KEY, ['id' => $id]);
        }

        return $id;
    }

    public function instanceId(): ?string
    {
        $host = $this->host();

        return $host === null ? null : $this->installId() . '-' . substr(hash('sha256', $host), 0, 12);
    }

    public function host(): ?string
    {
        $host = parse_url($this->baseUrl(), PHP_URL_HOST);

        return is_string($host) && $host !== '' ? strtolower(rtrim($host, '.')) : null;
    }

    public function baseUrl(): string
    {
        try {
            $store = $this->storeManager->getDefaultStoreView();
            if ($store === null) {
                return '';
            }

            return (string) $store->getBaseUrl(UrlInterface::URL_TYPE_WEB, true);
        } catch (\Throwable) {
            return '';
        }
    }
}
