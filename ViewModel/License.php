<?php

declare(strict_types=1);

namespace Solution25\Guard25\ViewModel;

use Magento\Backend\Model\Session as BackendSession;
use Magento\Backend\Model\UrlInterface;
use Magento\Framework\Locale\ResolverInterface;
use Magento\Framework\Stdlib\DateTime\TimezoneInterface;
use Magento\Framework\View\Asset\Repository as AssetRepository;
use Magento\Framework\View\Element\Block\ArgumentInterface;
use Solution25\Guard25\Cloud\Cloud;
use Solution25\Guard25\Cloud\PlanCatalog;
use Solution25\Guard25\Cloud\Services;

/**
 * guard25 → License (same screens as the WooCommerce plugin: ask, connected, paused).
 */
class License implements ArgumentInterface
{
    private const LEGAL_URL = 'https://my.solution25.com/legal/';
    private const SERVICE_ROWS = ['uptime_monitoring', 'offsite_log', 'offsite_alerts', 'security_reports', 'vulnerability_alerts', 'ip_reputation'];

    /** @var array<string, mixed>|null */
    private ?array $license = null;

    public function __construct(
        private readonly Cloud $cloud,
        private readonly Services $services,
        private readonly UrlInterface $url,
        private readonly TimezoneInterface $timezone,
        private readonly BackendSession $session,
        private readonly AssetRepository $assets,
        private readonly PlanCatalog $planCatalog,
        private readonly ResolverInterface $locale
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function license(): array
    {
        return $this->license ??= $this->cloud->license();
    }

    public function isConnected(): bool
    {
        return $this->cloud->isConnected();
    }

    public function isConfigured(): bool
    {
        return $this->license()['state'] !== Cloud::STATE_NOT_CONFIGURED;
    }

    public function stateLabel(): string
    {
        $state = (string) $this->license()['state'];

        return (string) (Cloud::stateLabels()[$state] ?? $state);
    }

    public function planName(): string
    {
        $license = $this->license();

        return $license['plan_name'] !== '' ? (string) $license['plan_name'] : $this->cloud->planLabel((string) $license['plan']);
    }

    /**
     * Plan cards while this shop has no active license (as on Shopware), from the license service's catalog.
     */
    public function showPlans(): bool
    {
        return !$this->license()['active'];
    }

    /**
     * @return array{available: bool, plans: list<array{id: string, name: string, recommended: bool, price: string, tagline: string, audience: string, base: string, lines: list<string>, current: bool}>}
     */
    public function plans(): array
    {
        $catalog = $this->planCatalog->get();
        $names = Cloud::featureNames();
        $current = (string) $this->license()['plan'];
        $rows = [];
        $previous = null;
        foreach ($catalog['plans'] as $plan) {
            $highlights = array_values(array_filter(array_map(fn (array $text): string => $this->localized($text), $plan['highlights'])));
            $added = $previous === null ? $plan['features'] : array_values(array_diff($plan['features'], $previous['features']));
            $rows[] = [
                'id' => (string) $plan['id'],
                'name' => (string) $plan['name'],
                'recommended' => (bool) $plan['recommended'],
                'price' => is_array($plan['price']) ? $this->price((int) $plan['price']['amount'], (string) $plan['price']['currency']) : '',
                'tagline' => $this->localized($plan['tagline']),
                'audience' => $this->localized($plan['audience']),
                'base' => $previous === null ? '' : (string) $previous['name'],
                'lines' => $highlights !== [] ? $highlights : array_map(static fn (string $id): string => (string) ($names[$id] ?? $id), $added),
                'current' => $current !== '' && $current === $plan['id'],
            ];
            $previous = $plan;
        }

        return ['available' => $catalog['available'], 'plans' => $rows];
    }

    public function termsUrl(): string
    {
        return self::LEGAL_URL . 'terms-of-use?lang=' . $this->legalLanguage();
    }

    public function privacyUrl(): string
    {
        return self::LEGAL_URL . 'privacy?lang=' . $this->legalLanguage();
    }

    public function statusTone(): string
    {
        $license = $this->license();
        if (!$license['active']) {
            return 'off';
        }

        return $license['state'] === Cloud::STATE_GRACE ? 'warn' : 'on';
    }

    public function heroLead(): string
    {
        $license = $this->license();
        if ($license['state'] === Cloud::STATE_GRACE && $license['grace_until']) {
            return (string) __('This key was renewed. Paste the new key before %1, then this shop keeps its protection.', $this->date((int) $license['grace_until']));
        }

        return (string) __('Every protection of your plan is switched on. guard25 checks the license once an hour with my.solution25.');
    }

    public function pausedHelp(): string
    {
        $help = [
            Cloud::STATE_UNREACHABLE => __('The license service has not answered for too long, so the guard25 cloud services stopped. The free protections keep running: two-factor login, IP blocking, the firewall, the configuration lock, the activity log, the guessable password check and account notes. Make sure this shop can reach the service, then click Check now.'),
            Cloud::STATE_INACTIVE => __('The subscription ended or is unpaid. Renew it on my.solution25; guard25 switches back on with the next check.'),
            Cloud::STATE_REPLACED => __('This key was replaced by a new one. Paste the new key from my.solution25.'),
            Cloud::STATE_INVALID => __('This key was revoked. Paste a new key from my.solution25.'),
            Cloud::STATE_DISCONNECTED => __('This shop was disconnected on my.solution25. Reconnect it, or paste another key.'),
            Cloud::STATE_SHOP_LIMIT => __('Your plan is used on all the shops it allows. Disconnect a shop on my.solution25 or upgrade, then reconnect.'),
            Cloud::STATE_MOVED => __('This shop now runs at a different address, so it counts as a new shop. guard25 connects it with the next check; if your plan has no shop left, disconnect the old address on my.solution25.'),
        ];

        return (string) ($help[$this->license()['state']] ?? __('The license of this shop is not active, so the guard25 cloud services stopped. The free protections keep running: two-factor login, IP blocking, the firewall, the configuration lock, the activity log, the guessable password check and account notes. Renew the license or install another one.'));
    }

    public function needsReconnect(): bool
    {
        return in_array($this->license()['state'], [Cloud::STATE_DISCONNECTED, Cloud::STATE_SHOP_LIMIT, Cloud::STATE_MOVED], true);
    }

    public function lastError(): string
    {
        $error = (string) $this->license()['error'];

        return $error === '' ? '' : (string) Cloud::errorMessage($error);
    }

    public function lastCheck(): string
    {
        $checked = (int) $this->license()['checked_at'];

        return $checked ? $this->ago($checked) : (string) __('Never');
    }

    /**
     * Free features first, then the plan's features.
     *
     * @return list<array{name: string, on: bool, label: string}>
     */
    public function protections(): array
    {
        $license = $this->license();
        $active = (bool) $license['active'];
        $plan = $active ? (array) $license['features'] : [];
        $names = Cloud::featureNames();
        $order = array_merge(Cloud::FREE, array_diff(Cloud::FEATURES, Cloud::FREE));
        $rows = [];
        // Free and in the shop, without a feature of their own in the license.
        foreach ([__('Activity log in the shop'), __('Guessable admin password check'), __('Account notes')] as $name) {
            $rows[] = ['name' => (string) $name, 'on' => true, 'label' => (string) __('Free · On')];
        }
        foreach ($order as $id) {
            if (in_array($id, Cloud::FREE, true)) {
                $rows[] = ['name' => (string) $names[$id], 'on' => true, 'label' => (string) __('Free · On')];
                continue;
            }
            if ($id === 'offsite_log') {
                // The same service as the activity history (one row): every plan lists activity_log, older ones offsite_log.
                continue;
            }
            $inPlan = in_array($id, $plan, true) || ($id === 'activity_log' && in_array('offsite_log', $plan, true));
            $rows[] = [
                'name' => (string) $names[$id],
                'on' => $inPlan,
                'label' => (string) ($inPlan ? __('On') : ($active ? __('Not in your plan') : __('Off'))),
            ];
        }

        return $rows;
    }

    public function canUpgrade(): bool
    {
        $license = $this->license();

        return $license['active'] && array_diff(Cloud::FEATURES, Cloud::FREE, (array) $license['features']) !== [];
    }

    public function servicesIntro(): string
    {
        $status = $this->services->status();

        return $status === null
            ? (string) __('What guard25 cloud does for this shop, away from it. The status shows after the next check (once an hour, or Check now).')
            : (string) __('What guard25 cloud does for this shop, away from it. Status of %1.', $this->ago((int) ($status['at'] ?? 0)));
    }

    /**
     * @return list<array{name: string, tone: string, value: string}>
     */
    public function serviceRows(): array
    {
        $license = $this->license();
        $status = $this->services->status();
        $names = Cloud::featureNames();
        $rows = [];
        foreach (self::SERVICE_ROWS as $id) {
            $inPlan = in_array($id, (array) $license['features'], true)
                || ($id === 'offsite_log' && in_array('activity_log', (array) $license['features'], true));
            $data = $status === null ? null : ($status[$id] ?? null);
            $tone = 'on';
            if (!$inPlan || ($status !== null && $data === null)) {
                $tone = '';
                $value = (string) __('Not in your plan');
            } elseif ($data === null) {
                $value = (string) __('On');
            } else {
                [$tone, $value] = $this->serviceValue($id, $data);
            }
            $failure = $tone !== '' ? ($this->services->failure($id) ?? ($id === 'offsite_log' ? $this->services->failure('activity_log') : null)) : null;
            if ($failure !== null) {
                $tone = 'warn';
                $value .= ' · ' . __('not reachable since %1, guard25 retries', $this->ago($failure['since']));
            }
            $rows[] = ['name' => (string) $names[$id], 'tone' => $tone, 'value' => $value];
        }

        return $rows;
    }

    public function formError(string $form): string
    {
        $error = $this->session->getData('guard25_form_error');
        if (!is_array($error) || ($error['form'] ?? '') !== $form) {
            return '';
        }
        $this->session->unsetData('guard25_form_error');

        return (string) ($error['message'] ?? '');
    }

    public function installUrl(): string
    {
        return $this->url->getUrl('guard25/license/install');
    }

    public function checkUrl(): string
    {
        return $this->url->getUrl('guard25/license/check');
    }

    public function disconnectUrl(): string
    {
        return $this->url->getUrl('guard25/license/disconnect');
    }

    public function registrationLink(): string
    {
        return $this->cloud->registrationLink($this->url->getUrl('guard25/license/index'));
    }

    public function portalUrl(): string
    {
        return $this->cloud->portalUrl();
    }

    public function logoUrl(): string
    {
        return $this->assets->getUrl('Solution25_Guard25::images/guard25-logo-white.svg');
    }

    /**
     * @return list<string>
     */
    public function dataAlways(): array
    {
        return [
            (string) __('the shop address and a random installation ID'),
            (string) __('the Magento, PHP and guard25 versions and the shop language'),
            (string) __('which protections are switched on, and counts: failed logins and blocks of the last 7 days'),
        ];
    }

    /**
     * @return list<string>
     */
    public function dataByPlan(): array
    {
        return [
            (string) __('Leaked passwords: the first 5 characters of the SHA-1 hash of a password when it is set or used to log in, never the password; guard25 cloud answers with the matching leaked hashes and the check runs in the shop'),
            (string) __("Emails from guard25 cloud: the addresses guard25's email notifications go to, with the hourly check"),
            (string) __('Email alerts: the text of each security alert, the weekly summary and the test email (subject and lines, which can name usernames, IP addresses, settings and scan findings), for guard25 cloud to send to those addresses'),
            (string) __('Vulnerability alerts: once a day, the names and versions of the installed Composer packages'),
            (string) __('Security reports: once a day, counts for the weekly report: failed logins, blocked IP addresses, administrators with and without two-factor login, open scan findings, leaked and weak passwords and the age of the last scan'),
            (string) __('Activity history (every plan): every new entry of the activity log, with the username and IP address it names, kept by guard25 cloud for a year; can be switched off in Settings'),
            (string) __('IP reputation feed: the IP addresses this shop blocked (IPv6 as their /64 network) and why'),
            (string) __('Uptime monitoring: the store front address, which guard25 cloud then opens every 5 minutes'),
            (string) __('Malware scan: path, size and SHA-256 fingerprint of the files that can carry code (PHP, JavaScript, templates, server settings, small files), the MD5 of Magento\'s own files with the installed Magento version, a fingerprint of the installed Composer packages list, and the content of a code file only when guard25 cloud has not checked its fingerprint before (never of app/etc/env.php, config.php, auth.json, .env, key, certificate, dump or export files); with the security scan also settings, CMS blocks and pages, email templates and widgets that contain scripts. guard25 cloud keeps the fingerprints of the PHP and JavaScript files to find new and changed ones'),
            (string) __('Security scan: PHP version and Magento settings that affect security, the shop addresses, administrator usernames with their creation and last login dates and whether they use two-factor login, API integration names, the file names in pub/, pub/media/ and the Magento folder, and the script, iframe and meta tags found in settings, CMS blocks and pages, email templates and widgets'),
            (string) __('Cloud check of suspicious files: SHA-256 fingerprints of suspicious files, never the files'),
        ];
    }

    public function date(int $time): string
    {
        return $this->timezone->formatDateTime(
            (new \DateTimeImmutable('@' . $time)),
            \IntlDateFormatter::MEDIUM,
            \IntlDateFormatter::SHORT
        );
    }

    public function ago(int $time): string
    {
        $seconds = max(0, time() - $time);

        return (string) match (true) {
            $seconds < 60 => __('just now'),
            $seconds < 3600 => __('%1 min ago', (int) floor($seconds / 60)),
            $seconds < 86400 => __('%1 h ago', (int) floor($seconds / 3600)),
            default => __('%1 days ago', (int) floor($seconds / 86400)),
        };
    }

    /**
     * @param array<string, mixed> $data
     * @return array{0: string, 1: string}
     */
    private function serviceValue(string $id, array $data): array
    {
        switch ($id) {
            case 'uptime_monitoring':
                $percent = static fn ($value): string => $value === null ? '–' : number_format((float) $value, 2) . ' %';
                if ($data['state'] === 'down') {
                    return ['off', $data['since'] ? (string) __('Down since %1', $this->ago((int) $data['since'])) : (string) __('Down')];
                }
                if ($data['state'] === 'unmonitorable' || $data['url'] === '') {
                    return ['warn', (string) __('The shop address cannot be checked from outside')];
                }
                if ($data['state'] !== 'up') {
                    return ['on', (string) __('Waiting for the first check')];
                }

                return ['on', (string) __('Up · %1 (24 h) · %2 (7 days)', $percent($data['day']), $percent($data['week']))];
            case 'offsite_log':
                $text = (string) __('%1 events stored', (int) ($data['events'] ?? 0));
                if ($data['last']) {
                    $text .= ' · ' . __('last %1', $this->ago((int) $data['last']));
                }

                return ['on', $text];
            case 'offsite_alerts':
                if ($data['fallback'] || $data['recipients'] === []) {
                    return ['on', (string) __('Emails go to the license owner')];
                }

                return ['on', (string) __('Emails go to %1', implode(', ', $data['recipients']))];
            case 'security_reports':
                return ['on', $data['next'] ? (string) __('Next report %1', $this->date((int) $data['next'])) : (string) __('Weekly, by email')];
            case 'vulnerability_alerts':
                if (!$data['checked']) {
                    return ['on', (string) __('Waiting for the first check')];
                }
                $affected = (int) ($data['affected'] ?? 0);
                $text = $affected > 0 ? (string) __('%1 known vulnerabilities', $affected) : (string) __('None known');

                return [$affected > 0 ? 'warn' : 'on', $text . ' · ' . __('checked %1', $this->ago((int) $data['checked']))];
            case 'ip_reputation':
                return ['on', (string) __('%1 known attackers', (int) ($data['entries'] ?? 0))];
        }

        return ['on', (string) __('On')];
    }

    private function legalLanguage(): string
    {
        return $this->language() === 'de' ? 'de' : 'en';
    }

    private function language(): string
    {
        return strtolower(substr((string) $this->locale->getLocale(), 0, 2));
    }

    /**
     * @param array{en: string, de: string} $text
     */
    private function localized(array $text): string
    {
        return $this->language() === 'de' && $text['de'] !== '' ? $text['de'] : $text['en'];
    }

    private function price(int $amount, string $currency): string
    {
        $locale = (string) $this->locale->getLocale();
        if (class_exists(\NumberFormatter::class)) {
            $formatter = new \NumberFormatter($locale, \NumberFormatter::CURRENCY);
            $digits = $formatter->getAttribute(\NumberFormatter::FRACTION_DIGITS);
            $value = $amount / 10 ** (int) $digits;
            if ($value == floor($value)) {
                $formatter->setAttribute(\NumberFormatter::MAX_FRACTION_DIGITS, 0);
            }
            $formatted = $formatter->formatCurrency($value, $currency);
            if (is_string($formatted)) {
                return $formatted;
            }
        }

        return number_format($amount / 100, 2) . ' ' . $currency;
    }
}
