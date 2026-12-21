<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Customer\Api\AccountManagementInterface;
use Solution25\Guard25\IpBlocking\LoginGuard;
use Solution25\Guard25\Passwords\CustomerLoginCheck;

/**
 * Every customer login (storefront form, REST customer token, GraphQL generateCustomerToken) goes
 * through AccountManagement::authenticate. After a successful login the password is checked against data
 * breaches (never blocks the login).
 */
class CustomerLoginPlugin
{
    public function __construct(
        private readonly LoginGuard $guard,
        private readonly CustomerLoginCheck $passwordCheck
    ) {
    }

    public function aroundAuthenticate(
        AccountManagementInterface $subject,
        callable $proceed,
        mixed $username,
        #[\SensitiveParameter] mixed $password
    ): mixed {
        $this->guard->refuseBlocked();
        try {
            $customer = $proceed($username, $password);
        } catch (\Throwable $exception) {
            $this->guard->failed($exception, (string) $username, 'customer');
            throw $exception;
        }
        $this->guard->succeeded();
        try {
            $this->passwordCheck->check($customer, (string) $password);
        } catch (\Throwable) {
            // The password check never breaks a login.
        }

        return $customer;
    }
}
