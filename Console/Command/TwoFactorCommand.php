<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Solution25\Guard25\TwoFactor\Status;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ConfirmationQuestion;

/**
 * bin/magento guard25:2fa list|reset <username>
 */
class TwoFactorCommand extends Command
{
    public function __construct(
        private readonly Status $status,
        private readonly State $appState
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('guard25:2fa')
            ->setDescription('guard25: two-factor login status of admin accounts, and removing it from one')
            ->addArgument('action', InputArgument::OPTIONAL, 'list|reset', 'list')
            ->addArgument('username', InputArgument::OPTIONAL, 'Admin username (reset)')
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
        if (!$this->status->moduleEnabled()) {
            $output->writeln("<comment>Magento's two-factor login module is switched off. Switch it on with:</comment>");
            $output->writeln('  bin/magento module:enable Magento_TwoFactorAuth && bin/magento setup:upgrade');
        }

        return match ((string) $input->getArgument('action')) {
            'list' => $this->list($input, $output),
            'reset' => $this->reset($input, $output),
            default => $this->fail($output, 'Unknown action. Use list or reset.'),
        };
    }

    private function list(InputInterface $input, OutputInterface $output): int
    {
        $users = $this->status->users();
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($users, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        $table = new Table($output);
        $table->setHeaders(['ID', 'Username', 'Two-factor login', 'Recovery codes', 'Locked', 'Active']);
        foreach ($users as $user) {
            $table->addRow([
                $user['user_id'],
                $user['username'],
                ['on' => 'on', 'not_set_up' => 'not set up', 'off' => 'off'][$user['status']] ?? $user['status'],
                $user['status'] === 'on' ? $user['recovery'] : '-',
                $user['locked'] || $user['paused'] ? 'yes' : 'no',
                $user['is_active'] ? 'yes' : 'no',
            ]);
        }
        $table->render();

        return Command::SUCCESS;
    }

    private function reset(InputInterface $input, OutputInterface $output): int
    {
        $username = trim((string) $input->getArgument('username'));
        if ($username === '') {
            return $this->fail($output, 'Give the username: bin/magento guard25:2fa reset <username>');
        }
        $user = null;
        foreach ($this->status->users() as $candidate) {
            if (strcasecmp($candidate['username'], $username) === 0) {
                $user = $candidate;
                break;
            }
        }
        if ($user === null) {
            return $this->fail($output, 'No admin account with that username.');
        }
        if (!$input->getOption('yes') && $input->isInteractive()) {
            $question = new ConfirmationQuestion(sprintf('Remove two-factor login of %s? [y/N] ', $user['username']), false);
            if (!$this->getHelper('question')->ask($input, $output, $question)) {
                $output->writeln('Nothing changed.');

                return Command::SUCCESS;
            }
        }
        if (!$this->status->reset($user['user_id'], $user['username'], 'cli')) {
            return $this->fail($output, 'Nothing to remove while the module is switched off.');
        }
        $output->writeln(sprintf('Two-factor login of %s was removed. The account sets it up again at its next login.', $user['username']));

        return Command::SUCCESS;
    }

    private function fail(OutputInterface $output, string $message): int
    {
        $output->writeln('<error>' . $message . '</error>');

        return Command::FAILURE;
    }
}
