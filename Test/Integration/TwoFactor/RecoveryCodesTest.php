<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Integration\TwoFactor;

use Magento\TestFramework\Helper\Bootstrap;
use Magento\User\Model\User;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\TwoFactor\RecoveryCodes;

/**
 * @magentoDbIsolation enabled
 */
class RecoveryCodesTest extends TestCase
{
    public function testEachCodeWorksOnceAndOnlyForItsUser(): void
    {
        $userId = (int) Bootstrap::getObjectManager()->create(User::class)
            ->loadByUsername(\Magento\TestFramework\Bootstrap::ADMIN_NAME)->getId();
        $this->assertGreaterThan(0, $userId);
        $codes = Bootstrap::getObjectManager()->get(RecoveryCodes::class);

        $plain = $codes->generate($userId);
        $this->assertCount(RecoveryCodes::COUNT, $plain);
        $this->assertCount(RecoveryCodes::COUNT, array_unique($plain));
        foreach ($plain as $code) {
            $this->assertMatchesRegularExpression('/^[a-z2-9]{5}-[a-z2-9]{5}$/', $code);
        }
        $this->assertSame(RecoveryCodes::COUNT, $codes->count($userId));

        $this->assertNull($codes->use($userId + 999, $plain[0]), 'another user cannot use it');
        $this->assertSame(9, $codes->use($userId, strtoupper(str_replace('-', ' ', $plain[0]))), 'case and separators do not matter');
        $this->assertNull($codes->use($userId, $plain[0]), 'used codes are gone');
        $this->assertNull($codes->use($userId, 'aaaaa-aaaaa'));
        $this->assertNull($codes->use($userId, '123456'));

        $again = $codes->generate($userId);
        $this->assertNull($codes->use($userId, $plain[1]), 'new codes replace the old ones');
        $this->assertSame(9, $codes->use($userId, $again[3]));

        $codes->delete($userId);
        $this->assertSame(0, $codes->count($userId));
    }
}
