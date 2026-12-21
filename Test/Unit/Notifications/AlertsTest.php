<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Notifications;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Controller\Adminhtml\Settings\Save;
use Solution25\Guard25\Notifications\Alerts;

class AlertsTest extends TestCase
{
    public function testMailTextIsCleaned(): void
    {
        $this->assertSame("Line 1\nLine 2\tend", Alerts::plain("Line 1\nLine 2\tend\x00\x1B"));
        $this->assertSame('[guard25] HIGH: x Bcc: evil@example.invalid', Alerts::oneLine("[guard25] HIGH: x\r\nBcc: evil@example.invalid"));
    }

    public function testSeverityOrder(): void
    {
        $this->assertGreaterThan(Alerts::rank('high'), Alerts::rank('critical'));
        $this->assertGreaterThan(Alerts::rank('medium'), Alerts::rank('high'));
        $this->assertSame(0, Alerts::rank('unknown'));
    }

    public function testRecipientList(): void
    {
        $list = Save::emails("Owner@Example.com, ops@example.invalid\nnot-an-email; owner@example.com");
        $this->assertSame(['owner@example.com', 'ops@example.invalid'], $list['valid']);
        $this->assertSame(['not-an-email'], $list['invalid']);
        $many = Save::emails(implode(',', array_map(static fn (int $i): string => "a$i@example.invalid", range(1, 15))));
        $this->assertCount(10, $many['valid']);
    }
}
