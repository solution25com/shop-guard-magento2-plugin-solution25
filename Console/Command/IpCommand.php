<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Solution25\Guard25\IpBlocking\Blocker;
use Solution25\Guard25\IpBlocking\IpRange;
use Solution25\Guard25\IpBlocking\Settings;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ConfirmationQuestion;

/**
 * bin/magento guard25:ip list|block|unblock: the way back in when you locked yourself out.
 */
class IpCommand extends Command
{
    private const ACTIONS = ['list', 'block', 'unblock'];

    public function __construct(
        private readonly Blocker $blocker,
        private readonly State $appState
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('guard25:ip')
            ->setDescription('guard25: list, block and unblock IP addresses')
            ->addArgument('action', InputArgument::OPTIONAL, implode('|', self::ACTIONS), 'list')
            ->addArgument('ip', InputArgument::IS_ARRAY | InputArgument::OPTIONAL, 'IP address(es)')
            ->addOption('attempts', null, InputOption::VALUE_NONE, 'list: addresses with failed logins that are not blocked')
            ->addOption('minutes', null, InputOption::VALUE_REQUIRED, 'block: duration in minutes, 0 for permanent', '1440')
            ->addOption('reason', null, InputOption::VALUE_REQUIRED, 'block: reason', '')
            ->addOption('all', null, InputOption::VALUE_NONE, 'unblock: every address and failure counter')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'Confirm without asking')
            ->addOption('json', null, InputOption::VALUE_NONE, 'list: output as JSON');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $this->appState->setAreaCode(Area::AREA_ADMINHTML);
        } catch (\Throwable) {
            // Already set.
        }
        $action = (string) $input->getArgument('action');
        $ips = array_map('strval', (array) $input->getArgument('ip'));

        return match ($action) {
            'list' => $this->list($input, $output),
            'block' => $this->block($ips, $input, $output),
            'unblock' => $this->unblock($ips, $input, $output),
            default => $this->fail($output, sprintf('Unknown action "%s". Use %s.', $action, implode(', ', self::ACTIONS))),
        };
    }

    private function list(InputInterface $input, OutputInterface $output): int
    {
        $attempts = (bool) $input->getOption('attempts');
        $result = $this->blocker->query(['view' => $attempts ? 'attempts' : 'blocked', 'per_page' => 500]);
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        if ($result['items'] === []) {
            $output->writeln($attempts ? 'No failed logins from addresses that are not blocked.' : 'No IP address is blocked.');

            return Command::SUCCESS;
        }
        $table = new Table($output);
        if ($attempts) {
            $table->setHeaders(['IP', 'Failed logins', 'Last username', 'Where', 'Last attempt (UTC)']);
            foreach ($result['items'] as $row) {
                $table->addRow([$row['ip'], $row['attempts'], $this->clean($row['last_username']), $row['channel'], $row['last_attempt_at']]);
            }
        } else {
            $table->setHeaders(['IP', 'Type', 'Reason', 'Blocked (UTC)', 'Expires (UTC)', 'Hits']);
            foreach ($result['items'] as $row) {
                $expires = (int) $row['is_permanent'] === 1 ? 'never' : $row['blocked_until'];
                $table->addRow([$row['ip'], $row['block_type'], $this->clean($row['reason']), $row['blocked_at'], $expires, $row['hits']]);
            }
        }
        $table->render();
        if ($result['total'] > count($result['items'])) {
            $output->writeln(sprintf('Showing %d of %d.', count($result['items']), $result['total']));
        }

        return Command::SUCCESS;
    }

    /**
     * @param list<string> $ips
     */
    private function block(array $ips, InputInterface $input, OutputInterface $output): int
    {
        if ($ips === []) {
            return $this->fail($output, 'Give the IP address to block.');
        }
        $minutes = (string) $input->getOption('minutes');
        if (!ctype_digit($minutes) || strlen($minutes) > 7 || (int) $minutes > 5256000) {
            return $this->fail($output, '--minutes must be 0 (permanent) or a number of minutes up to 5256000 (10 years).');
        }
        $status = Command::SUCCESS;
        foreach ($ips as $ip) {
            $normalized = IpRange::normalize($ip);
            if ($normalized === '') {
                $output->writeln(sprintf('<error>Not a valid IP address: %s</error>', $this->clean($ip)));
                $status = Command::FAILURE;
            } elseif ($this->blocker->isAllowlisted($normalized)) {
                $output->writeln(sprintf('<error>%s is on the allowlist. Remove it from the allowlist first.</error>', $normalized));
                $status = Command::FAILURE;
            } elseif ($this->blocker->block($normalized, (int) $minutes, (string) $input->getOption('reason'), 'manual')) {
                $output->writeln(sprintf('Blocked %s %s.', $normalized, (int) $minutes === 0 ? 'permanently' : 'for ' . (int) $minutes . ' minutes'));
            } else {
                $output->writeln(sprintf('<error>Could not block %s.</error>', $normalized));
                $status = Command::FAILURE;
            }
        }

        return $status;
    }

    /**
     * @param list<string> $ips
     */
    private function unblock(array $ips, InputInterface $input, OutputInterface $output): int
    {
        if ($input->getOption('all')) {
            if (!$input->getOption('yes') && $input->isInteractive()) {
                $question = new ConfirmationQuestion('Remove every IP block and failure counter? [y/N] ', false);
                if (!$this->getHelper('question')->ask($input, $output, $question)) {
                    $output->writeln('Nothing changed.');

                    return Command::SUCCESS;
                }
            }
            $output->writeln(sprintf('Removed %d entries.', $this->blocker->unblockAll()));

            return Command::SUCCESS;
        }
        if ($ips === []) {
            return $this->fail($output, 'Give the IP address to unblock, or --all.');
        }
        foreach ($ips as $ip) {
            $output->writeln($this->blocker->unblock($ip)
                ? sprintf('Unblocked %s.', IpRange::normalize($ip))
                : sprintf('%s was not blocked.', $this->clean($ip)));
        }

        return Command::SUCCESS;
    }

    private function fail(OutputInterface $output, string $message): int
    {
        $output->writeln('<error>' . $message . '</error>');

        return Command::FAILURE;
    }

    /**
     * Usernames and reasons come from visitors: no terminal control characters.
     */
    private function clean(mixed $text): string
    {
        return mb_substr((string) preg_replace('/[\x00-\x1F\x7F\x{80}-\x{9F}]/u', '', (string) $text), 0, 80);
    }
}
