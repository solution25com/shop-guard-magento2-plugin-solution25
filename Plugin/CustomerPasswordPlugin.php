<?php

declare(strict_types=1);

namespace Solution25\Guard25\Plugin;

use Magento\Customer\Api\AccountManagementInterface;
use Magento\Customer\Api\Data\CustomerInterface;
use Solution25\Guard25\Passwords\LeakedPasswords;

/**
 * Refuses a leaked new customer password: registration, password change and reset, on the storefront,
 * over REST and over GraphQL (all of them go through AccountManagement).
 */
class CustomerPasswordPlugin
{
    public function __construct(private readonly LeakedPasswords $leaked)
    {
    }

    public function beforeCreateAccount(AccountManagementInterface $subject, CustomerInterface $customer, #[\SensitiveParameter] mixed $password = null, mixed $redirectUrl = ''): ?array
    {
        if (is_string($password) && $password !== '') {
            $this->leaked->assertNotLeaked($password, LeakedPasswords::CUSTOMER, 'customer_registration');
        }

        return null;
    }

    public function beforeChangePassword(AccountManagementInterface $subject, mixed $email, #[\SensitiveParameter] mixed $currentPassword, #[\SensitiveParameter] mixed $newPassword): ?array
    {
        $this->leaked->assertNotLeaked((string) $newPassword, LeakedPasswords::CUSTOMER, 'customer_password_change');

        return null;
    }

    public function beforeChangePasswordById(AccountManagementInterface $subject, mixed $customerId, #[\SensitiveParameter] mixed $currentPassword, #[\SensitiveParameter] mixed $newPassword): ?array
    {
        $this->leaked->assertNotLeaked((string) $newPassword, LeakedPasswords::CUSTOMER, 'customer_password_change');

        return null;
    }

    public function beforeResetPassword(AccountManagementInterface $subject, mixed $email, mixed $resetToken, #[\SensitiveParameter] mixed $newPassword): ?array
    {
        $this->leaked->assertNotLeaked((string) $newPassword, LeakedPasswords::CUSTOMER, 'customer_password_reset');

        return null;
    }
}
