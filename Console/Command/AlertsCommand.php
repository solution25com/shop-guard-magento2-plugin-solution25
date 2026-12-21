<?php

declare(strict_types=1);

namespace Solution25\Guard25\Console\Command;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Solution25\Guard25\Cloud\OffsiteLog;
use Solution25\Guard25\Cloud\SecurityReports;
use Solution25\Guard25\Cloud\Services;
use Solution25\Guard25\Notifications\Alerts;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * bin/magento guard25:alerts status|test|send|digest|offsite|report: email alerts and the cloud services that
 * run by cron (off-site log, security report), for checking the setup or catching up after cron was down.
 */
class AlertsCommand extends Command
{
    private const ACTIONS = ['status', 'test', 'send', 'digest', 'offsite', 'report'];

    public function __construct(
        private readonly Alerts $alerts,
        private readonly OffsiteLog $offsiteLog,
        private readonly SecurityReports $reports,
        private readonly Services $services,
        private readonly State $appState
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setName('guard25:alerts')
            ->setDescription('guard25: email alerts and cloud services: status, test (email), send (outbox now), digest (weekly summary now), offsite (copy the log now), report (send today\'s figures now)')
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
        switch ($action) {
            case 'test':
                $recipients = $this->alerts->test();
                if ($recipients === null) {
                    $output->writeln('<error>Email alerts are not in your plan, or no guard25 license is active.</error>');

                    return Command::FAILURE;
                }
                [$sent, $failed] = $this->alerts->send();
                $to = $recipients !== [] ? implode(', ', $recipients) : 'the license owner';
                $output->writeln(sprintf('Test email to %s: %s', $to, $failed > 0 && $sent === 0 ? '<error>not handed to guard25 cloud, see the outbox error; tried again by cron</error>' : '<info>handed to guard25 cloud, which sends it</info>'));

                return $failed > 0 && $sent === 0 ? Command::FAILURE : Command::SUCCESS;
            case 'send':
                [$sent, $failed] = $this->alerts->send();
                $output->writeln(sprintf('Sent %d, failed %d.', $sent, $failed));

                return $failed > 0 ? Command::FAILURE : Command::SUCCESS;
            case 'digest':
                if (!$this->alerts->digest(true)) {
                    $output->writeln('<error>Email alerts are not in your plan, or no guard25 license is active.</error>');

                    return Command::FAILURE;
                }
                [$sent] = $this->alerts->send();
                $output->writeln(sprintf('Weekly summary queued; %d email(s) handed on.', $sent));

                return Command::SUCCESS;
            case 'offsite':
                $count = $this->offsiteLog->upload();
                $failure = $this->services->failure($this->offsiteLog->feature());
                $output->writeln(sprintf('Copied %d event(s); %d waiting.', $count, $this->offsiteLog->pending()));
                if ($failure !== null) {
                    $output->writeln(sprintf('<error>guard25 cloud did not accept the copy: %s</error>', $failure['code']));

                    return Command::FAILURE;
                }

                return Command::SUCCESS;
            case 'report':
                $error = $this->reports->sendIfDue(true);
                if ($error !== null) {
                    $output->writeln('<error>' . $error . '</error>');

                    return Command::FAILURE;
                }
                $output->writeln('<info>Sent:</info> ' . json_encode($this->reports->last()['metrics'] ?? [], JSON_UNESCAPED_SLASHES));

                return Command::SUCCESS;
            case 'status':
                return $this->status($input, $output);
        }
        $output->writeln(sprintf('<error>Unknown action "%s". Use %s.</error>', $action, implode(', ', self::ACTIONS)));

        return Command::INVALID;
    }

    private function status(InputInterface $input, OutputInterface $output): int
    {
        $offsite = $this->offsiteLog->state();
        $status = [
            'email_alerts' => $this->alerts->enabled(),
            'recipients' => $this->alerts->recipients(),
            'outbox' => $this->alerts->outbox(),
            'offsite_log' => $this->offsiteLog->isEnabled(),
            'offsite_uploaded' => $offsite['uploaded'] > 0 ? gmdate('Y-m-d H:i:s', $offsite['uploaded']) . ' UTC' : null,
            'offsite_waiting' => $this->offsiteLog->pending(),
            'report_last' => $this->reports->last()['day'] ?? null,
            'failures' => array_filter([
                'offsite_log' => $this->services->failure($this->offsiteLog->feature()),
                'security_reports' => $this->services->failure('security_reports'),
            ]),
        ];
        if ($input->getOption('json')) {
            $output->writeln((string) json_encode($status, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

            return Command::SUCCESS;
        }
        $output->writeln(sprintf('Email alerts: %s, to %s', $status['email_alerts'] ? 'on' : 'off', implode(', ', $status['recipients']) ?: '(nobody)'));
        $output->writeln(sprintf(
            'Outbox: %d waiting, %d given up, %d sent in 7 days, last %s',
            $status['outbox']['waiting'],
            $status['outbox']['failed'],
            $status['outbox']['sent_week'],
            $status['outbox']['last_sent'] ?? 'never'
        ));
        $output->writeln(sprintf('Off-site log: %s, last copy %s, %d waiting', $status['offsite_log'] ? 'on' : 'off', $status['offsite_uploaded'] ?? 'never', $status['offsite_waiting']));
        $output->writeln(sprintf('Security report: last day sent %s', $status['report_last'] ?? 'never'));
        foreach ($status['failures'] as $feature => $failure) {
            $output->writeln(sprintf('<comment>%s: failing since %s UTC (%s), next try %s UTC</comment>', $feature, gmdate('Y-m-d H:i', $failure['since']), $failure['code'], gmdate('Y-m-d H:i', $failure['retry'])));
        }

        return Command::SUCCESS;
    }
}
