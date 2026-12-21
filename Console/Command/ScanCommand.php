<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Solution25\Guard25\Scan\Findings;
use Solution25\Guard25\Scan\Scanner;
use Solution25\Guard25\Scan\Vulnerabilities;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * bin/magento guard25:scan full|quick|status|findings|vulnerabilities
 */
class ScanCommand extends Command
{
    private const ACTIONS = ['full', 'quick', 'status', 'findings', 'vulnerabilities'];

    public function __construct(
        private readonly Scanner $scanner,
        private readonly Findings $findings,
        private readonly Vulnerabilities $vulnerabilities,
        private readonly State $appState
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('guard25:scan')
            ->setDescription('guard25: run a security scan (full|quick), show the last one (status), open problems (findings) or known vulnerabilities')
            ->addArgument('action', InputArgument::OPTIONAL, implode('|', self::ACTIONS), 'status')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Output as JSON');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $this->appState->setAreaCode(Area::AREA_ADMINHTML);
        } catch (\Throwable) {
            // Already set.
        }
        $action = (string) $input->getArgument('action');
        $json = (bool) $input->getOption('json');
        if (!in_array($action, self::ACTIONS, true)) {
            $output->writeln(sprintf('<error>Unknown action "%s". Use %s.</error>', $action, implode(', ', self::ACTIONS)));

            return Command::FAILURE;
        }
        if (in_array($action, ['full', 'quick'], true)) {
            if (!$this->scanner->available()) {
                $output->writeln('<error>The security scan is not in your plan, or no guard25 license is active.</error>');

                return Command::FAILURE;
            }
            $phase = '';
            $this->scanner->runToEnd($action, 'cli', static function (array $progress) use ($output, $json, &$phase): void {
                if (!$json && !empty($progress['running']) && $progress['phase'] !== $phase) {
                    $phase = (string) $progress['phase'];
                    $output->writeln(sprintf('  %d/%d %s (%d files)', $progress['step'], $progress['steps'], $phase, $progress['files']));
                }
            });
            $action = 'status';
        }

        return match ($action) {
            'findings' => $this->showFindings($output, $json),
            'vulnerabilities' => $this->showVulnerabilities($output, $json),
            default => $this->showStatus($output, $json),
        };
    }

    private function showStatus(OutputInterface $output, bool $json): int
    {
        $last = $this->scanner->last();
        $job = $this->scanner->job();
        if ($json) {
            $output->writeln((string) json_encode(['running' => $job !== null ? $this->scanner->progress($job) : null, 'last' => $last], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        if ($job !== null) {
            $progress = $this->scanner->progress($job);
            $output->writeln(sprintf('A %s scan is running: %s (step %d of %d).', $progress['type'], $progress['phase'], $progress['step'], $progress['steps']));
        }
        if ($last === null) {
            $output->writeln('No scan has finished yet. Run: bin/magento guard25:scan full');

            return Command::SUCCESS;
        }
        $counts = $last['counts'];
        $output->writeln(sprintf(
            '%s scan #%d finished %s UTC in %ds: %d files (%d read), %d new problem(s).',
            ucfirst((string) $last['type']),
            $last['id'],
            gmdate('Y-m-d H:i', (int) $last['finished']),
            (int) $last['finished'] - (int) $last['started'],
            $last['files'],
            $last['read'],
            count($last['new'])
        ));
        $output->writeln(sprintf('Open: %d critical, %d high, %d medium, %d low.', $counts['critical'], $counts['high'], $counts['medium'], $counts['low']));
        foreach ($last['new'] as $new) {
            $output->writeln(sprintf('  new  %-8s %s%s', $new['severity'], $new['title'], $new['item'] !== '' ? ' (' . $new['item'] . ')' : ''));
        }
        $output->writeln('Not covered:');
        foreach ($last['coverage'] as $line) {
            $output->writeln('  - ' . $line);
        }

        return Command::SUCCESS;
    }

    private function showFindings(OutputInterface $output, bool $json): int
    {
        $rows = $this->findings->query(Findings::OPEN, 1000);
        if ($json) {
            $output->writeln((string) json_encode($rows, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        if ($rows === []) {
            $output->writeln('No open problems.');

            return Command::SUCCESS;
        }
        $checks = Findings::checks();
        $table = new Table($output);
        $table->setHeaders(['ID', 'Severity', 'Problem', 'Affected', 'Check', 'First seen (UTC)']);
        foreach ($rows as $row) {
            $table->addRow([$row['finding_id'], $row['severity'], mb_strimwidth((string) $row['title'], 0, 70, '…'), mb_strimwidth((string) $row['item'], 0, 50, '…'), $checks[$row['check_id']] ?? $row['check_id'], $row['first_seen']]);
        }
        $table->render();

        return Command::SUCCESS;
    }

    private function showVulnerabilities(OutputInterface $output, bool $json): int
    {
        $error = $this->vulnerabilities->check();
        $state = $this->vulnerabilities->state();
        if ($json) {
            $output->writeln((string) json_encode(['error' => $error] + $state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return $error === null ? Command::SUCCESS : Command::FAILURE;
        }
        if ($error !== null) {
            $output->writeln('<error>' . $error . '</error>');
        }
        $output->writeln(sprintf('%d Composer packages checked %s UTC.', $state['packages'], $state['checked_at'] ? gmdate('Y-m-d H:i', $state['checked_at']) : 'never'));
        if ($state['affected'] === []) {
            $output->writeln('No known vulnerabilities.');
        } else {
            $table = new Table($output);
            $table->setHeaders(['Severity', 'Package', 'Installed', 'Fixed in', 'Advisory']);
            foreach ($state['affected'] as $item) {
                $table->addRow([$item['severity'], $item['package'], $item['version'], $item['fixed_in'] ?: '–', mb_strimwidth($item['title'], 0, 70, '…') . ($item['cve'] !== '' ? ' (' . $item['cve'] . ')' : '')]);
            }
            $table->render();
        }
        if ($state['unversioned'] !== []) {
            $output->writeln('Not checked (no Composer version): ' . implode(', ', $state['unversioned']));
        }

        return $error === null ? Command::SUCCESS : Command::FAILURE;
    }
}
