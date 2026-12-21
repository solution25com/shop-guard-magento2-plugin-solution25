<?php

declare(strict_types=1);

namespace Solution25\Guard25\Cloud;

use Magento\Framework\App\Config\ScopeConfigInterface;

/**
 * Check-in fields for the server features: the address to monitor and where service emails go.
 */
class CheckInFields
{
    public const MAIL_FEATURES = ['offsite_alerts', 'uptime_monitoring', 'vulnerability_alerts', 'security_reports'];
    private const MAX_RECIPIENTS = 10;
    private const RECIPIENTS_PATH = 'guard25/alerts/recipients';
    private const GENERAL_EMAIL_PATH = 'trans_email/ident_general/email';

    public function __construct(
        private readonly InstallationId $installation,
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    /**
     * @param list<string> $features
     * @return array<string, mixed>
     */
    public function fields(array $features): array
    {
        $fields = [];
        $url = $this->monitorUrl();
        if ($url !== null) {
            $fields['monitorUrl'] = $url;
        }
        if (array_intersect(self::MAIL_FEATURES, $features) !== []) {
            $fields['alertRecipients'] = $this->alertRecipients();
        }

        return $fields;
    }

    public function monitorUrl(): ?string
    {
        $parts = parse_url(trim($this->installation->baseUrl()));
        if (!is_array($parts) || !in_array(strtolower((string) ($parts['scheme'] ?? '')), ['http', 'https'], true)
            || !isset($parts['host']) || isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        $url = strtolower((string) $parts['scheme']) . '://' . strtolower((string) $parts['host'])
            . (isset($parts['port']) ? ':' . $parts['port'] : '') . rtrim((string) ($parts['path'] ?? ''), '/') . '/';

        return strlen($url) <= 255 ? $url : null;
    }

    /**
     * @return list<string>
     */
    public function alertRecipients(): array
    {
        $configured = (string) $this->scopeConfig->getValue(self::RECIPIENTS_PATH);
        $candidates = $configured !== '' ? preg_split('/[\s,;]+/', $configured) : [];
        if ($candidates === [] || $candidates === false) {
            $candidates = [(string) $this->scopeConfig->getValue(self::GENERAL_EMAIL_PATH)];
        }
        $emails = [];
        foreach ($candidates as $email) {
            $email = strtolower(trim((string) $email));
            if ($email !== '' && strlen($email) <= 254 && filter_var($email, FILTER_VALIDATE_EMAIL) !== false) {
                $emails[$email] = true;
            }
        }

        return array_slice(array_keys($emails), 0, self::MAX_RECIPIENTS);
    }
}
