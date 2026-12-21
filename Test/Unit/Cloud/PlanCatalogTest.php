<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Cloud;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Cloud\PlanCatalog;

class PlanCatalogTest extends TestCase
{
    public function testPicksTheMagentoProduct(): void
    {
        $catalog = PlanCatalog::normalize(['products' => [
            ['id' => 'guard25-shopware', 'plans' => [['id' => 'plan_shopware0001', 'name' => 'Shopware Basic']]],
            ['id' => 'guard25-magento', 'plans' => [
                [
                    'id' => 'plan_2bb11d25c0d7',
                    'name' => 'Basic',
                    'price' => ['amount' => 9900, 'currency' => 'EUR', 'interval' => 'year'],
                    'features' => ['leaked_passwords', 'firewall', 'made_up'],
                    'tagline' => ['en' => 'Keeps strangers out.', 'de' => 'Hält Fremde draußen.'],
                    'highlights' => [['en' => 'Leaked passwords refused', 'de' => 'Geleakte Passwörter werden abgelehnt'], ['de' => 'nur deutsch']],
                    'recommended' => false,
                ],
                ['id' => 'plan_3d6618141485', 'name' => 'Pro', 'recommended' => true, 'price' => ['amount' => 13900, 'currency' => 'EUR', 'interval' => 'month']],
            ]],
        ]]);

        self::assertTrue($catalog['available']);
        self::assertSame(['Basic', 'Pro'], array_column($catalog['plans'], 'name'));
        $basic = $catalog['plans'][0];
        self::assertSame(['amount' => 9900, 'currency' => 'EUR'], $basic['price']);
        self::assertSame(['leaked_passwords', 'firewall'], $basic['features']);
        self::assertSame('Hält Fremde draußen.', $basic['tagline']['de']);
        self::assertCount(1, $basic['highlights']);
        self::assertNull($catalog['plans'][1]['price'], 'only yearly prices are shown');
        self::assertTrue($catalog['plans'][1]['recommended']);
    }

    public function testUnavailableWithoutMagentoPlans(): void
    {
        self::assertFalse(PlanCatalog::normalize([])['available']);
        self::assertFalse(PlanCatalog::normalize(['products' => [['id' => 'guard25-wordpress', 'plans' => [['id' => 'plan_a', 'name' => 'Basic']]]]])['available']);
        self::assertFalse(PlanCatalog::normalize(['products' => [['id' => 'guard25-magento', 'plans' => [['id' => 'Bad Id', 'name' => 'Basic'], ['id' => 'plan_b', 'name' => '']]]]])['available']);
    }

    public function testStripsControlCharactersAndLongTexts(): void
    {
        $catalog = PlanCatalog::normalize(['products' => [['id' => 'guard25-magento', 'plans' => [
            ['id' => 'plan_c', 'name' => "Basic\n\x07", 'tagline' => ['en' => str_repeat('a', 500)]],
        ]]]]);

        self::assertSame('Basic', $catalog['plans'][0]['name']);
        self::assertSame(200, mb_strlen($catalog['plans'][0]['tagline']['en']));
    }
}
