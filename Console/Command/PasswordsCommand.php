<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\Passwords\LeakedPasswords;
use Solution25\Guard25\Passwords\WeakPasswordAudit;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * bin/magento guard25:passwords list|audit: accounts with leaked passwords, and administrators with guessable ones.
 */
class PasswordsCommand extends Command
{
    private const ACTIONS = ['list', 'audit'];

    public function __construct(
        private readonly LeakedPasswords $leaked,
        private readonly WeakPasswordAudit $audit,
        private readonly EventLog $eventLog,
        private readonly State $appState
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('guard25:passwords')
            ->setDescription('guard25: accounts with leaked passwords (list) and administrators with guessable passwords (audit)')
            ->addArgument('action', InputArgument::OPTIONAL, implode('|', self::ACTIONS), 'list')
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
        if (!in_array($action, self::ACTIONS, true)) {
            $output->writeln(sprintf('<error>Unknown action "%s". Use %s.</error>', $action, implode(', ', self::ACTIONS)));

            return Command::FAILURE;
        }

        return $action === 'audit' ? $this->audit($input, $output) : $this->list($input, $output);
    }

    private function list(InputInterface $input, OutputInterface $output): int
    {
        $rows = [];
        foreach ([LeakedPasswords::ADMIN, LeakedPasswords::CUSTOMER] as $type) {
            foreach ($this->leaked->flagged($type, 500) as $row) {
                $rows[] = ['type' => $type] + $row;
            }
        }
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode(['enabled' => $this->leaked->enabled(), 'accounts' => $rows], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        if (!$this->leaked->enabled()) {
            $output->writeln('<comment>Leaked password protection is off (not in the plan, or switched off in guard25 → Settings).</comment>');
        }
        if ($rows === []) {
            $output->writeln('No account is known to use a leaked password.');

            return Command::SUCCESS;
        }
        $table = new Table($output);
        $table->setHeaders(['Type', 'ID', 'Account', 'Times found', 'Detected (UTC)']);
        foreach ($rows as $row) {
            $table->addRow([$row['type'], $row['id'], $row['name'], number_format($row['times_found']), $row['flagged_at']]);
        }
        $table->render();

        return Command::SUCCESS;
    }

    private function audit(InputInterface $input, OutputInterface $output): int
    {
        $found = $this->audit->run();
        if ($found !== []) {
            $this->eventLog->log(
                'weak_password_found',
                EventLog::HIGH,
                (string) __('%1 administrator(s) use a password attackers guess first: %2.', count($found), implode(', ', array_column($found, 'username'))),
                ['count' => count($found)]
            );
        }
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($found, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        if ($found === []) {
            $output->writeln('No administrator uses a common password or one based on the username or the shop name.');

            return Command::SUCCESS;
        }
        $table = new Table($output);
        $table->setHeaders(['ID', 'Administrator', 'Password']);
        foreach ($found as $row) {
            $table->addRow([$row['id'], $row['username'], $row['reason'] === 'common' ? 'one of the most common passwords' : 'based on the username, name or shop name']);
        }
        $table->render();
        $output->writeln('Ask these administrators to set a new password (Account Setting), or set one under System → Permissions → All Users.');

        return Command::SUCCESS;
    }
}
