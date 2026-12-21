<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Solution25\Guard25\Cloud\Rules;
use Solution25\Guard25\Firewall\EarlyFirewall;
use Solution25\Guard25\Firewall\IpReputation;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ConfirmationQuestion;

/**
 * bin/magento guard25:firewall status|on|off|sync: the firewall before Magento.
 */
class FirewallCommand extends Command
{
    private const ACTIONS = ['status', 'on', 'off', 'sync'];

    public function __construct(
        private readonly EarlyFirewall $firewall,
        private readonly Rules $rules,
        private readonly IpReputation $reputation,
        private readonly State $appState
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('guard25:firewall')
            ->setDescription('guard25: the firewall before Magento (status, on, off, sync)')
            ->addArgument('action', InputArgument::OPTIONAL, implode('|', self::ACTIONS), 'status')
            ->addOption('method', null, InputOption::VALUE_REQUIRED, 'on: user_ini (PHP-FPM, nginx) or htaccess (Apache with mod_php)')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'off: confirm without asking')
            ->addOption('json', null, InputOption::VALUE_NONE, 'status: output as JSON');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $this->appState->setAreaCode(Area::AREA_ADMINHTML);
        } catch (\Throwable) {
            // Already set.
        }
        $action = (string) $input->getArgument('action');

        return match ($action) {
            'status' => $this->status($input, $output),
            'on' => $this->on($input, $output),
            'off' => $this->off($input, $output),
            'sync' => $this->sync($output),
            default => $this->fail($output, sprintf('Unknown action "%s". Use %s.', $action, implode(', ', self::ACTIONS))),
        };
    }

    private function status(InputInterface $input, OutputInterface $output): int
    {
        $status = $this->firewall->status();
        $reputation = $this->reputation->state();
        $data = [
            'state' => $status['state'],
            'method' => $this->firewall->isEnabled() ? $this->firewall->method() : null,
            'emergency_switch' => $this->firewall->isSwitchedOff(),
            'rules_version' => $this->rules->version(),
            'rules_synced_at' => $this->rules->syncedAt() ?: null,
            'ip_reputation_entries' => count($reputation['entries']),
            'ip_reputation_synced_at' => $reputation['synced_at'] ?: null,
        ];
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        $output->writeln(sprintf('<info>%s</info>: %s', $status['label'], $status['detail']));
        if ($data['method'] !== null) {
            $output->writeln('Method: ' . $data['method']);
        }
        $output->writeln('Detection rules: ' . ($data['rules_version'] !== '' ? $data['rules_version'] . ', fetched ' . gmdate('Y-m-d H:i', (int) $data['rules_synced_at']) . ' UTC' : 'none yet'));
        $output->writeln('IP reputation list: ' . ($data['ip_reputation_synced_at'] !== null
            ? $data['ip_reputation_entries'] . ' entries, fetched ' . gmdate('Y-m-d H:i', (int) $data['ip_reputation_synced_at']) . ' UTC'
            : 'not fetched yet'));

        return Command::SUCCESS;
    }

    private function on(InputInterface $input, OutputInterface $output): int
    {
        $method = (string) $input->getOption('method');
        if ($method !== '' && !in_array($method, EarlyFirewall::METHODS, true)) {
            return $this->fail($output, 'Use --method=user_ini or --method=htaccess.');
        }
        $this->rules->sync();
        $error = $this->firewall->enable($method, 'cli');
        if ($error !== null) {
            return $this->fail($output, $error);
        }
        $output->writeln('<info>The firewall before Magento is switched on.</info> PHP-FPM reads pub/.user.ini every few minutes, so it starts within 5 minutes.');

        return Command::SUCCESS;
    }

    private function off(InputInterface $input, OutputInterface $output): int
    {
        if (!$input->getOption('yes')) {
            $question = new ConfirmationQuestion('Switch the firewall before Magento off and remove its files? [y/N] ', false);
            if (!$this->getHelper('question')->ask($input, $output, $question)) {
                return Command::FAILURE;
            }
        }
        $this->firewall->disable('cli');
        $output->writeln('<info>The firewall before Magento is switched off.</info> The firewall inside Magento keeps working.');

        return Command::SUCCESS;
    }

    private function sync(OutputInterface $output): int
    {
        $output->writeln('Detection rules: ' . $this->rules->sync(true));
        $output->writeln('IP reputation list: ' . $this->reputation->sync());
        $output->writeln('Requests imported from the firewall log: ' . $this->firewall->importLog());
        $this->firewall->refresh();

        return Command::SUCCESS;
    }

    private function fail(OutputInterface $output, string $message): int
    {
        $output->writeln('<error>' . $message . '</error>');

        return Command::FAILURE;
    }
}
