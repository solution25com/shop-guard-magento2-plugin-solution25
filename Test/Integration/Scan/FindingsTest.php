<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Integration\Scan;

use Magento\TestFramework\Helper\Bootstrap;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Scan\Findings;

/**
 * @magentoDbIsolation enabled
 */
class FindingsTest extends TestCase
{
    public function testLifecycleOfAFinding(): void
    {
        $findings = Bootstrap::getObjectManager()->get(Findings::class);

        $this->assertTrue($findings->report(1, 'malware', 'eval-1', 'critical', 'Malware in a.php', 'an encoded payload', 'pub/a.php', 'file'));
        $this->assertFalse($findings->report(2, 'malware', 'eval-1', 'critical', 'Malware in a.php', 'again', 'pub/a.php', 'file'), 'a known finding is not new');
        $findings->report(2, 'files', 'changed-b', 'high', 'Changed b.php', '', 'pub/b.php', 'file');

        $open = $findings->query(Findings::OPEN, 500, 'malware');
        $this->assertCount(1, $open);
        $id = (int) $open[0]['finding_id'];
        $this->assertSame(1, $findings->counts()['critical'] ?? null);

        $this->assertTrue($findings->setIgnored($id, true));
        $this->assertCount(0, $findings->query(Findings::OPEN, 500, 'malware'));
        $this->assertCount(1, $findings->query(Findings::IGNORED, 500, 'malware'));
        $this->assertTrue($findings->setIgnored($id, false));

        $this->assertTrue($findings->isOpen('files', 'changed-b'));
        $this->assertSame(1, $findings->fixItem('files', 'pub/b.php'));
        $this->assertFalse($findings->isOpen('files', 'changed-b'));
        $this->assertCount(0, $findings->query(Findings::OPEN, 500, 'files'));

        // A scan that no longer sees the malware closes it.
        $this->assertSame(1, $findings->resolveUnseen(3, ['malware']));
        $this->assertSame(Findings::FIXED, $findings->get($id)['status']);
    }
}
