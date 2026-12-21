<?php

declare(strict_types=1);

namespace Solution25\Guard25\Controller\Adminhtml\Settings;

use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\OffsiteLog;
use Solution25\Guard25\ConfigLock\ConfigLock;
use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Solution25\Guard25\EventLog\EventLog;
use Solution25\Guard25\IpBlocking\IpRange;
use Solution25\Guard25\IpBlocking\Settings;
use Solution25\Guard25\Cron\LogRetention;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'Solution25_Guard25::settings';

    private const LABELS = [
        'login/enabled' => 'Block attacking IPs',
        'login/max_attempts' => 'Failed logins before blocking',
        'login/window' => 'Count failed logins over',
        'login/duration' => 'Block for',
        'login/scope' => 'A blocked IP cannot open',
        'ip/allowlist' => 'Allowlist',
        'ip/source' => 'Read visitor IP from',
        'ip/trusted_proxies' => 'Trusted proxies',
        'log/retention_days' => 'Keep log entries for',
        'passwords/leaked' => 'Refuse leaked passwords',
        'passwords/customers' => 'Check customer passwords',
        'scan/auto' => 'Scan automatically',
        'log/offsite' => 'Off-site copy of the activity log',
        'alerts/enabled' => 'Email alerts',
        'alerts/recipients' => 'Alert recipients',
        'alerts/min_severity' => 'Email events of',
        'alerts/cooldown' => 'At most one email per kind of event every',
        'alerts/digest' => 'Weekly summary',
        'alerts/users' => 'Tell administrators about their own account',
    ];

    /**
     * Settings shown on the page only when the plan includes the feature. Without it they are not on the
     * form, so the stored values are kept instead of being read as switched off or emptied.
     */
    private const PLAN_FIELDS = [
        'alerts/enabled' => 'email_alerts',
        'alerts/recipients' => 'email_alerts',
        'alerts/min_severity' => 'email_alerts',
        'alerts/cooldown' => 'email_alerts',
        'alerts/digest' => 'email_alerts',
    ];

    public function __construct(
        Context $context,
        private readonly Settings $settings,
        private readonly EventLog $eventLog,
        private readonly ConfigLock $lock,
        private readonly Cloud $cloud,
        private readonly OffsiteLog $offsiteLog
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        if ($this->lock->refuse((string) __('change guard25 settings'), ['setting' => 'guard25.settings'])) {
            $this->messageManager->addErrorMessage(ConfigLock::message());

            return $this->resultRedirectFactory->create()->setPath('guard25/settings/index');
        }
        $request = $this->getRequest();
        $window = (int) $request->getParam('window');
        $duration = (int) $request->getParam('duration');
        $scope = (string) $request->getParam('scope');
        $source = (string) $request->getParam('source');
        $allowlist = IpRange::parseList($this->text('allowlist'));
        $proxies = IpRange::parseList($this->text('trusted_proxies'));
        $recipients = self::emails($this->text('alert_recipients'));
        $minSeverity = (string) $request->getParam('min_severity');
        $cooldown = (int) $request->getParam('cooldown');

        $values = [
            'login/enabled' => $request->getParam('enabled') ? 1 : 0,
            'login/max_attempts' => $this->number('max_attempts', 1, 50, (int) $this->settings->get('login/max_attempts')),
            'login/window' => array_key_exists($window, Settings::windowChoices()) ? $window : 15,
            'login/duration' => array_key_exists($duration, Settings::durationChoices()) ? $duration : 60,
            'login/scope' => array_key_exists($scope, Settings::scopeChoices()) ? $scope : 'site',
            'ip/allowlist' => implode("\n", $allowlist['valid']),
            'ip/source' => array_key_exists($source, Settings::sourceChoices()) ? $source : 'REMOTE_ADDR',
            'ip/trusted_proxies' => implode("\n", $proxies['valid']),
            'log/retention_days' => LogRetention::days($this->number('retention_days', 1, PHP_INT_MAX, (int) $this->settings->get('log/retention_days'))),
            'passwords/leaked' => $request->getParam('leaked') ? 1 : 0,
            'passwords/customers' => $request->getParam('leaked_customers') ? 1 : 0,
            'scan/auto' => $request->getParam('scan_auto') ? 1 : 0,
            'log/offsite' => $request->getParam('offsite_log') ? 1 : 0,
            'alerts/enabled' => $request->getParam('alerts') ? 1 : 0,
            'alerts/recipients' => implode("\n", $recipients['valid']),
            'alerts/min_severity' => array_key_exists($minSeverity, Settings::severityChoices()) ? $minSeverity : 'high',
            'alerts/cooldown' => array_key_exists($cooldown, Settings::cooldownChoices()) ? $cooldown : 60,
            'alerts/digest' => $request->getParam('digest') ? 1 : 0,
            'alerts/users' => $request->getParam('alerts_users') ? 1 : 0,
        ];

        foreach (self::PLAN_FIELDS as $key => $feature) {
            if (!$this->cloud->has($feature)) {
                unset($values[$key]);
            }
        }
        if (!$this->offsiteLog->allowed()) {
            unset($values['log/offsite']);
        }

        $changed = [];
        $off = [];
        $before = [];
        $after = [];
        foreach ($values as $key => $value) {
            $old = (string) $this->settings->get($key);
            if ($old !== (string) $value) {
                $changed[$key] = self::LABELS[$key];
                $before[] = self::LABELS[$key] . ': ' . self::shown($old);
                $after[] = self::LABELS[$key] . ': ' . self::shown((string) $value);
                if (in_array($key, Settings::PROTECTION_SWITCHES, true) && $old === '1' && (string) $value === '0') {
                    $off[] = $key;
                }
            }
        }
        if ($changed !== []) {
            $this->eventLog->log(
                'settings_changed',
                $off !== [] ? EventLog::CRITICAL : EventLog::HIGH,
                $off !== []
                    ? (string) __('guard25 settings changed: %1. Switched off: %2.', implode(', ', $changed), implode(', ', array_map(static fn (string $key): string => self::LABELS[$key], $off)))
                    : (string) __('guard25 settings changed: %1.', implode(', ', $changed)),
                [
                    'setting' => implode(', ', $changed), 'keys' => implode(',', array_keys($changed)), 'off' => implode(',', $off),
                    'old_value' => implode('; ', $before), 'new_value' => implode('; ', $after),
                ]
            );
        }
        // Saved after the log entry, so switching email alerts off is itself still emailed.
        $this->settings->save($values);
        $this->messageManager->addSuccessMessage(__('Settings saved.'));
        if ($recipients['invalid'] !== []) {
            $this->messageManager->addWarningMessage(
                __('Left out of the alert recipients, not a valid email address: %1', implode(', ', array_slice($recipients['invalid'], 0, 10)))
            );
        }
        if ($recipients['extra'] !== []) {
            $this->messageManager->addWarningMessage(
                __('Only the first 10 alert recipients are kept; left out: %1', implode(', ', array_slice($recipients['extra'], 0, 10)))
            );
        }
        foreach (['allowlist' => $allowlist, 'trusted proxies' => $proxies] as $name => $list) {
            if ($list['invalid'] !== []) {
                $this->messageManager->addWarningMessage(
                    __('Left out of the %1, not a valid IP address or range: %2', $name, implode(', ', array_slice($list['invalid'], 0, 10)))
                );
            }
        }

        return $this->resultRedirectFactory->create()->setPath('guard25/settings/index');
    }

    /**
     * A whole number from the form, kept between $min and $max. Empty or not a number keeps $current
     * (an empty field must never become the strictest value).
     */
    private function number(string $name, int $min, int $max, int $current): int
    {
        $raw = trim((string) $this->getRequest()->getParam($name));
        if (preg_match('/^-?\d{1,9}$/', $raw) !== 1) {
            return $current;
        }

        return min($max, max($min, (int) $raw));
    }

    /**
     * A setting value as written to the activity log: one line, "(empty)" when empty.
     */
    private static function shown(string $value): string
    {
        $value = trim((string) preg_replace('/\s*\n\s*/', ', ', $value));

        return $value === '' ? '(empty)' : mb_substr($value, 0, 300);
    }

    /**
     * At most 10 email addresses, from a list separated by commas, spaces or lines.
     *
     * @return array{valid: list<string>, invalid: list<string>, extra: list<string>}
     */
    public static function emails(string $text): array
    {
        $valid = [];
        $invalid = [];
        foreach (preg_split('/[\s,;]+/', $text) ?: [] as $email) {
            $email = strtolower(trim($email));
            if ($email === '') {
                continue;
            }
            if (strlen($email) <= 254 && filter_var($email, FILTER_VALIDATE_EMAIL) !== false) {
                $valid[$email] = $email;
            } else {
                $invalid[] = mb_substr($email, 0, 100);
            }
        }

        return ['valid' => array_slice(array_values($valid), 0, 10), 'invalid' => $invalid, 'extra' => array_slice(array_values($valid), 10)];
    }

    private function text(string $param): string
    {
        $value = $this->getRequest()->getParam($param, '');

        return is_string($value) ? mb_substr($value, 0, 20000) : '';
    }
}
