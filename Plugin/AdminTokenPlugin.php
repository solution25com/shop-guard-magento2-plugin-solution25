<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Integration\Api\AdminTokenServiceInterface;
use Solution25\Guard25\Audit\AccessChanges;
use Solution25\Guard25\IpBlocking\LoginGuard;

/**
 * POST /V1/integration/admin/token: refused for blocked addresses, failures counted, issued tokens logged.
 * Never the password.
 */
class AdminTokenPlugin
{
    public function __construct(
        private readonly AccessChanges $audit,
        private readonly LoginGuard $guard
    ) {
    }

    public function aroundCreateAdminAccessToken(
        AdminTokenServiceInterface $subject,
        callable $proceed,
        mixed $username,
        #[\SensitiveParameter] mixed $password
    ): mixed {
        $this->guard->refuseBlocked();
        try {
            $token = $proceed($username, $password);
        } catch (\Throwable $exception) {
            $this->guard->failed($exception, (string) $username, 'admin');
            throw $exception;
        }
        $this->guard->succeeded();
        try {
            $this->audit->adminTokenIssued((string) $username);
        } catch (\Throwable) {
            return $token;
        }

        return $token;
    }
}
