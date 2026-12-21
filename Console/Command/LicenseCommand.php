<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\Services;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ConfirmationQuestion;

/**
 * bin/magento guard25:license [status|activate|check|reconnect|deactivate]
 */
class LicenseCommand extends Command
{
    private const ACTIONS = ['status', 'activate', 'check', 'reconnect', 'deactivate'];

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('guard25:license')
            ->setDescription('Show, install, check or disconnect the guard25 license')
            ->addArgument('action', InputArgument::OPTIONAL, implode('|', self::ACTIONS), 'status')
            ->addArgument('key', InputArgument::OPTIONAL, 'License key (activate); prefer --stdin')
            ->addOption('stdin', null, InputOption::VALUE_NONE, 'Read the license key from standard input')
            ->addOption('usage-data', null, InputOption::VALUE_NONE, 'Share usage data (enabled protections, counts, language) with the check-in')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'Confirm without asking')
            ->addOption('json', null, InputOption::VALUE_NONE, 'Status as JSON');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $action = (string) $input->getArgument('action');
        if (!in_array($action, self::ACTIONS, true)) {
            $output->writeln('<error>Unknown action. Use one of: ' . implode(', ', self::ACTIONS) . '</error>');

            return Command::INVALID;
        }

        return match ($action) {
            'activate' => $this->activate($input, $output),
            'check', 'reconnect' => $this->check($action === 'reconnect', $input, $output),
            'deactivate' => $this->deactivate($input, $output),
            default => $this->status($input, $output),
        };
    }

    private function activate(InputInterface $input, OutputInterface $output): int
    {
        $key = $input->getOption('stdin') ? trim((string) fgets(STDIN)) : (string) $input->getArgument('key');
        if ($key === '') {
            $output->writeln('<error>Give the license key as argument or with --stdin.</error>');

            return Command::INVALID;
        }
        $result = $this->cloud->connect($key, (bool) $input->getOption('usage-data'), 'CLI');
        if (!$result['ok']) {
            $output->writeln('<error>' . Cloud::errorMessage((string) $result['error']) . '</error>');

            return Command::FAILURE;
        }
        $this->cloud->checkIn();
        $this->services->refreshStatus();
        $output->writeln('<info>License installed.</info>');

        return $this->status($input, $output);
    }

    private function check(bool $reconnect, InputInterface $input, OutputInterface $output): int
    {
        if (!$this->cloud->isConnected()) {
            $output->writeln('<error>No license is installed.</error>');

            return Command::FAILURE;
        }
        $this->cloud->checkIn($reconnect);
        if ($this->cloud->isLicensed()) {
            $this->services->refreshStatus();
        }

        return $this->status($input, $output);
    }

    private function deactivate(InputInterface $input, OutputInterface $output): int
    {
        if (!$this->cloud->isConnected()) {
            $output->writeln('No license is installed.');

            return Command::SUCCESS;
        }
        if (!$input->getOption('yes')) {
            if (!$input->isInteractive()) {
                $output->writeln('<error>Add --yes to disconnect in a non-interactive run.</error>');

                return Command::INVALID;
            }
            $question = new ConfirmationQuestion('Disconnect this shop from its guard25 license? The cloud services stop. [y/N] ', false);
            if (!$this->getHelper('question')->ask($input, $output, $question)) {
                return 2;
            }
        }
        $result = $this->cloud->disconnect('CLI');
        if (!$result['ok']) {
            $output->writeln('<error>' . Cloud::errorMessage((string) $result['error']) . '</error>');

            return Command::FAILURE;
        }
        $output->writeln('<info>License disconnected.</info>');

        return Command::SUCCESS;
    }

    private function status(InputInterface $input, OutputInterface $output): int
    {
        $license = $this->cloud->license();
        $labels = Cloud::stateLabels();
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($license + ['services' => $this->services->status()], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        $rows = [
            'Status' => (string) ($labels[$license['state']] ?? $license['state']),
            'Plan' => $license['plan_name'] !== '' ? $license['plan_name'] : $this->cloud->planLabel((string) $license['plan']),
            'Licensed to' => $license['licensed_to'],
            'License key' => $license['key_hint'],
            'Shops' => $license['shop_limit'] > 0 ? $license['shops_used'] . ' / ' . $license['shop_limit'] : '',
            'Paid until' => $license['paid_until'] ? gmdate('Y-m-d H:i', $license['paid_until']) . ' UTC' : '',
            'Token valid until' => $license['until'] ? gmdate('Y-m-d H:i', $license['until']) . ' UTC' : '',
            'Last check' => $license['checked_at'] ? gmdate('Y-m-d H:i:s', $license['checked_at']) . ' UTC' : 'Never',
            'Last error' => $license['error'] !== '' ? (string) Cloud::errorMessage($license['error']) : '',
            'Features' => implode(', ', array_unique(array_merge(Cloud::FREE, $license['features']))),
            'Usage data' => $license['telemetry_consent'] ? 'shared' : 'not shared',
            'Site ID' => $license['instance_id'],
        ];
        foreach ($rows as $label => $value) {
            if ($value !== '') {
                $output->writeln(sprintf('%-18s %s', $label . ':', $value));
            }
        }

        return Command::SUCCESS;
    }
}
