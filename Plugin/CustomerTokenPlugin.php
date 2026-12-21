<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Integration\Api\CustomerTokenServiceInterface;
use Solution25\Guard25\IpBlocking\LoginGuard;

/**
 * REST POST /V1/integration/customer/token and GraphQL generateCustomerToken. Magento's own throttler
 * refuses a username before AccountManagement::authenticate runs, so those attempts are counted here.
 */
class CustomerTokenPlugin
{
    public function __construct(private readonly LoginGuard $guard)
    {
    }

    public function aroundCreateCustomerAccessToken(
        CustomerTokenServiceInterface $subject,
        callable $proceed,
        mixed $username,
        #[\SensitiveParameter] mixed $password
    ): mixed {
        $this->guard->refuseBlocked();
        try {
            return $proceed($username, $password);
        } catch (\Throwable $exception) {
            $this->guard->failed($exception, (string) $username, 'customer');
            throw $exception;
        }
    }
}
