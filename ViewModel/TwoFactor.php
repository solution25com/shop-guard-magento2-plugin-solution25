<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Backend\Model\Session as BackendSession;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\AuthorizationInterface;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\TwoFactor\RecoveryCodes;
use Solution25\Guard25\TwoFactor\Status;

/**
 * guard25 → Two-factor login.
 */
class TwoFactor implements ArgumentInterface
{
    public const SESSION_CODES = 'guard25_new_recovery_codes';

    /** @var list<array<string, mixed>>|null */
    private ?array $users = null;

    public function __construct(
        private readonly Status $status,
        private readonly AuthSession $authSession,
        private readonly BackendSession $session,
        private readonly AuthorizationInterface $authorization,
        private readonly UrlInterface $url
    ) {
    }

    public function moduleEnabled(): bool
    {
        return $this->status->moduleEnabled();
    }

    /**
     * @return list<string>
     */
    public function providers(): array
    {
        return $this->status->forcedProviders();
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function users(): array
    {
        return $this->users ??= $this->status->users();
    }

    /**
     * @return array<string, mixed>|null
     */
    public function me(): ?array
    {
        $id = (int) $this->authSession->getUser()?->getId();
        foreach ($this->users() as $user) {
            if ($user['user_id'] === $id) {
                return $user;
            }
        }

        return null;
    }

    /**
     * Codes created on the previous request, shown once.
     *
     * @return list<string>
     */
    public function newCodes(): array
    {
        $codes = $this->session->getData(self::SESSION_CODES, true);

        return is_array($codes) ? array_values(array_filter($codes, 'is_string')) : [];
    }

    public function lowCodes(): int
    {
        return RecoveryCodes::LOW;
    }

    public function canManageUsers(): bool
    {
        return $this->authorization->isAllowed('Magento_User::acl_users');
    }

    public function codesUrl(): string
    {
        return $this->url->getUrl('guard25/twofactor/codes');
    }

    public function resetUrl(): string
    {
        return $this->url->getUrl('guard25/twofactor/reset');
    }

    public function userUrl(int $userId): string
    {
        return $this->url->getUrl('adminhtml/user/edit', ['user_id' => $userId]);
    }
}
