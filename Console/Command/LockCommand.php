<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Solution25\Guard25\ConfigLock\ConfigLock;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * bin/magento guard25:lock (lock again now) and guard25:unlock --minutes=30 (unlock for a while).
 */
class LockCommand extends Command
{
    public function __construct(private readonly ConfigLock $lock, private readonly string $mode = 'lock')
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        if ($this->mode === 'unlock') {
            $this->setName('guard25:unlock')
                ->setDescription('guard25: unlock the configuration lock for some minutes, so security settings can be changed in the admin')
                ->addOption('minutes', null, InputOption::VALUE_REQUIRED, 'Minutes, 1 to ' . ConfigLock::MAX_MINUTES, '30');

            return;
        }
        $this->setName('guard25:lock')
            ->setDescription('guard25: lock the configuration again now (or show its state with --status)')
            ->addOption('status', null, InputOption::VALUE_NONE, 'Only show whether it is locked');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (!$this->lock->available()) {
            $output->writeln('<comment>The configuration lock is not part of this shop\'s guard25 plan.</comment>');

            return $this->mode === 'unlock' ? Command::FAILURE : Command::SUCCESS;
        }
        if ($this->mode === 'unlock') {
            $minutes = (string) $input->getOption('minutes');
            if (preg_match('/^\d{1,4}$/', $minutes) !== 1 || (int) $minutes < 1 || (int) $minutes > ConfigLock::MAX_MINUTES) {
                $output->writeln(sprintf('<error>--minutes must be between 1 and %d.</error>', ConfigLock::MAX_MINUTES));

                return Command::INVALID;
            }
            $until = $this->lock->unlockFromServer((int) $minutes);
            $output->writeln(sprintf('<info>Unlocked until %s UTC.</info> It locks again by itself; lock now with: bin/magento guard25:lock', gmdate('Y-m-d H:i', $until)));

            return Command::SUCCESS;
        }
        if (!$input->getOption('status')) {
            $this->lock->lockFromServer();
        }
        $until = $this->lock->unlockedUntil();
        $output->writeln($until > 0 ? sprintf('Unlocked until %s UTC.', gmdate('Y-m-d H:i', $until)) : '<info>Locked.</info>');

        return Command::SUCCESS;
    }
}
