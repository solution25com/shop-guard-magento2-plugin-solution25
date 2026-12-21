<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Integration\IpBlocking;

use Magento\TestFramework\Helper\Bootstrap;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\IpBlocking\Blocker;

/**
 * @magentoDbIsolation enabled
 * @magentoAppIsolation enabled
 */
class BlockerTest extends TestCase
{
    /**
     * @magentoConfigFixture default/guard25/login/max_attempts 3
     */
    public function testBlocksAfterTheThirdFailedLogin(): void
    {
        $blocker = Bootstrap::getObjectManager()->get(Blocker::class);
        $ip = '203.0.113.7';

        $blocker->recordFailure('admin', 'admin', $ip);
        $blocker->recordFailure('admin', 'admin', $ip);
        $this->assertNull($blocker->activeBlock($ip));
        $blocker->recordFailure('someone', 'storefront', $ip);

        $block = $blocker->activeBlock($ip);
        $this->assertNotNull($block);
        $this->assertSame('auto', $block['block_type']);
        $this->assertNull($blocker->activeBlock('203.0.113.8'), 'other addresses are not blocked');

        $this->assertTrue($blocker->unblock($ip));
        $this->assertNull($blocker->activeBlock($ip));
    }

    /**
     * @magentoConfigFixture default/guard25/login/max_attempts 1
     * @magentoConfigFixture default/guard25/ip/allowlist 198.51.100.0/24
     */
    public function testNeverBlocksTheAllowlist(): void
    {
        $blocker = Bootstrap::getObjectManager()->get(Blocker::class);
        $blocker->recordFailure('admin', 'admin', '198.51.100.20');
        $this->assertNull($blocker->activeBlock('198.51.100.20'));
        $blocker->recordFailure('admin', 'admin', '198.51.101.20');
        $this->assertNotNull($blocker->activeBlock('198.51.101.20'));
    }

    /**
     * @magentoConfigFixture default/guard25/login/max_attempts 1
     * @magentoConfigFixture default/guard25/login/enabled 0
     */
    public function testSwitchedOffBlocksNothing(): void
    {
        $blocker = Bootstrap::getObjectManager()->get(Blocker::class);
        $blocker->recordFailure('admin', 'admin', '203.0.113.9');
        $this->assertNull($blocker->activeBlock('203.0.113.9'));
    }

    public function testManualBlockCountsAndExpires(): void
    {
        $blocker = Bootstrap::getObjectManager()->get(Blocker::class);
        $before = $blocker->countActive();
        $this->assertTrue($blocker->block('2001:db8::1', 60, 'manual test'));
        $this->assertSame($before + 1, $blocker->countActive());
        $this->assertNotNull($blocker->activeBlock('2001:0db8:0000::0001'), 'IPv6 is compared in its short form');
    }
}
