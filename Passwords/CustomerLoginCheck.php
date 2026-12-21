<?php

declare(strict_types=1);

namespace Solution25\Guard25\Passwords;

use Magento\Customer\Api\Data\CustomerInterface;
use Magento\Customer\Model\CustomerRegistry;
use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Magento\Framework\Message\ManagerInterface;

/**
 * After a customer login: checks the password against data breaches and warns the customer on the storefront.
 */
class CustomerLoginCheck
{
    public function __construct(
        private readonly LeakedPasswords $leaked,
        private readonly CustomerRegistry $registry,
        private readonly ManagerInterface $messages,
        private readonly State $appState
    ) {
    }

    public function check(mixed $customer, #[\SensitiveParameter] string $password): void
    {
        if (!$customer instanceof CustomerInterface || !$customer->getId() || !$this->leaked->enabled(LeakedPasswords::CUSTOMER)) {
            return;
        }
        $id = (int) $customer->getId();
        $hash = (string) $this->registry->retrieveSecureData($id)->getPasswordHash();
        $count = $this->leaked->evaluate(LeakedPasswords::CUSTOMER, $id, (string) $customer->getEmail(), $hash, $password);
        if ($count > 0 && $this->appState->getAreaCode() === Area::AREA_FRONTEND) {
            $this->messages->addWarningMessage(LeakedPasswords::alertText($count));
        }
    }
}
