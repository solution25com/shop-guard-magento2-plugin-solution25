<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Cloud;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\SecurityReports;

class SecurityReportsTest extends TestCase
{
    public function testCustomerLoginFailuresAreToldApartFromAdmins(): void
    {
        $this->assertTrue(SecurityReports::isCustomerFailure(['role' => 'customer', 'source' => 'rest']));
        $this->assertFalse(SecurityReports::isCustomerFailure(['role' => 'admin', 'source' => 'rest']));
        // Events logged before the role was recorded: the login channel decides.
        $this->assertTrue(SecurityReports::isCustomerFailure(['source' => 'storefront']));
        $this->assertTrue(SecurityReports::isCustomerFailure(['source' => 'graphql']));
        $this->assertFalse(SecurityReports::isCustomerFailure(['source' => 'admin']));
        $this->assertFalse(SecurityReports::isCustomerFailure([]));
    }
}
