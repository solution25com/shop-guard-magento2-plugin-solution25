<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Integration\EventLog;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Event\ManagerInterface;
use Magento\TestFramework\Helper\Bootstrap;
use PHPUnit\Framework\TestCase;
use Solution25\Guard25\EventLog\EventLog;

/**
 * @magentoDbIsolation enabled
 */
class EventLogTest extends TestCase
{
    public function testLogStoresTheEventAndTellsTheListeners(): void
    {
        $dispatched = [];
        $events = $this->createStub(ManagerInterface::class);
        $events->method('dispatch')->willReturnCallback(static function (string $name, array $data) use (&$dispatched): void {
            $dispatched[] = [$name, $data];
        });
        $log = Bootstrap::getObjectManager()->create(EventLog::class, ['eventManager' => $events]);

        $id = $log->log('lock_changed', EventLog::HIGH, 'Unlocked for 30 minutes.', [
            'minutes' => 30,
            'not_a_known_key' => 'dropped',
            'target' => str_repeat('x', 2500),
        ], 'deploy');

        $this->assertGreaterThan(0, $id);
        $row = $this->row($id);
        $this->assertSame('lock_changed', $row['event_type']);
        $this->assertSame('high', $row['severity']);
        $this->assertSame('deploy', $row['username']);
        $context = json_decode((string) $row['context'], true);
        $this->assertSame(30, $context['minutes']);
        $this->assertSame('cli', $context['source'], 'events from the command line say so');
        $this->assertArrayNotHasKey('not_a_known_key', $context);
        $this->assertSame(2000, mb_strlen($context['target']), 'long values are cut');

        $this->assertCount(1, $dispatched);
        [$name, $data] = $dispatched[0];
        $this->assertSame('guard25_event_logged', $name);
        $this->assertSame($id, $data['log_event']['id'], 'listeners get the stored event, with its ID');
        $this->assertSame(30, $data['log_event']['data']['minutes']);
    }

    public function testRefusesBadTypesAndUnknownSeverities(): void
    {
        $log = Bootstrap::getObjectManager()->get(EventLog::class);
        $this->assertSame(0, $log->log('Bad Type!', EventLog::LOW, 'x'));
        $id = $log->log('scan_finished', 'apocalyptic', 'x');
        $this->assertSame('low', $this->row($id)['severity']);
    }

    public function testQueryFiltersAndPurgeKeepsRecentEvents(): void
    {
        $log = Bootstrap::getObjectManager()->get(EventLog::class);
        $old = $log->log('admin_created', EventLog::HIGH, 'old event');
        $new = $log->log('admin_created', EventLog::HIGH, 'new event');
        $connection = Bootstrap::getObjectManager()->get(ResourceConnection::class)->getConnection();
        $connection->update(
            $connection->getTableName('guard25_event'),
            ['created_at' => gmdate('Y-m-d H:i:s', time() - 40 * 86400)],
            ['event_id = ?' => $old]
        );

        $found = $log->query(['event_type' => 'admin_created', 'severity' => 'high']);
        $ids = array_map('intval', array_column($found['items'], 'event_id'));
        $this->assertContains($old, $ids);
        $this->assertContains($new, $ids);

        $this->assertGreaterThanOrEqual(1, $log->purgeOlderThan(30));
        $this->assertNull($this->row($old));
        $this->assertNotNull($this->row($new));
    }

    private function row(int $id): ?array
    {
        $connection = Bootstrap::getObjectManager()->get(ResourceConnection::class)->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($connection->getTableName('guard25_event'))->where('event_id = ?', $id)
        );

        return $row ?: null;
    }
}
