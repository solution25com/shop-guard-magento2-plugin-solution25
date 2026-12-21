<?php

declare(strict_types=1);

namespace Solution25\Guard25\Audit;

use Magento\Config\Model\Config\Backend\Encrypted;
use Magento\Config\Model\Config\TypePool;
use Magento\Framework\App\Config\Value;
use Magento\Framework\App\ResourceConnection;
use Solution25\Guard25\EventLog\EventLog;

/**
 * Configuration changes (Stores > Configuration, Content > Design > Configuration, bin/magento config:set),
 * with old and new value. Secret values are never written to the log.
 */
class ConfigChanges
{
    /** Places attackers use to inject card skimmers or take over the shop. */
    private const CRITICAL = [
        'design/head/includes', 'design/footer/absolute_footer', 'design/head/default_description',
        'admin/url/', 'web/secure/base_url', 'web/unsecure/base_url', 'web/secure/base_link_url', 'web/unsecure/base_link_url',
    ];
    private const HIGH = [
        'admin/', 'twofactorauth/', 'customer/create_account/', 'customer/password/', 'customer/captcha/',
        'web/', 'oauth/', 'webapi/', 'dev/', 'system/', 'csp/', 'trans_email/', 'contact/email/', 'design/',
        'sales_email/', 'checkout/options/', 'payment/', 'guard25/', 'msp_securitysuite', 'recaptcha',
    ];
    private const SECRET = '/(pass(word)?|secret|token|private|api_?key|access_key|signature|credentials?)(_|\/|$)/i';
    private const SHOWN = 200;

    /** @var array<int, string|null> */
    private array $before = [];

    public function __construct(
        private readonly EventLog $eventLog,
        private readonly ResourceConnection $resource,
        private readonly TypePool $typePool
    ) {
    }

    public function beforeSave(Value $value): void
    {
        $this->before[spl_object_id($value)] = $this->stored($value);
    }

    public function afterSave(Value $value): void
    {
        $key = spl_object_id($value);
        $old = array_key_exists($key, $this->before) ? $this->before[$key] : null;
        unset($this->before[$key]);
        if ($old === null) {
            $old = $this->text($value->getOldValue());
        }
        $new = $this->text($value->getValue());
        if ($old === $new) {
            return;
        }
        $this->record($value, $old, $new, false);
    }

    public function afterDelete(Value $value): void
    {
        $this->record($value, $this->text($value->getValue()), null, true);
    }

    private function record(Value $value, ?string $old, ?string $new, bool $reset): void
    {
        $path = (string) $value->getPath();
        if ($path === '') {
            return;
        }
        $scope = $this->scope($value);
        $secret = $this->isSecret($value, $path);
        if ($path === 'design/theme/theme_id') {
            $this->eventLog->log(
                'theme_switched',
                EventLog::HIGH,
                (string) __('Theme of %1 switched from %2 to %3.', $scope, $this->themeName($old), $reset ? __('the default') : $this->themeName($new)),
                ['setting' => $path, 'scope' => $scope, 'old_value' => $this->themeName($old), 'new_value' => $reset ? 'default' : $this->themeName($new)]
            );

            return;
        }

        $shownOld = $secret ? (string) __('(hidden)') : $this->shorten($old);
        $shownNew = $secret ? (string) __('(hidden)') : $this->shorten($new);
        $message = $reset
            ? (string) __('Setting %1 (%2) reset to the default; it was "%3".', $path, $scope, $shownOld)
            : (string) __('Setting %1 (%2) changed from "%3" to "%4".', $path, $scope, $shownOld, $shownNew);
        $this->eventLog->log(
            'config_changed',
            $this->severity($path),
            $message,
            [
                'setting' => $path,
                'scope' => $scope,
                'old_value' => $secret ? null : $old,
                'new_value' => $secret ? null : ($reset ? null : $new),
                'result' => $reset ? 'reset' : 'changed',
            ]
        );
    }

    private function severity(string $path): string
    {
        foreach (self::CRITICAL as $prefix) {
            if (str_starts_with($path, $prefix)) {
                return EventLog::CRITICAL;
            }
        }
        foreach (self::HIGH as $prefix) {
            if (str_starts_with($path, $prefix)) {
                return EventLog::HIGH;
            }
        }

        return EventLog::LOW;
    }

    private function isSecret(Value $value, string $path): bool
    {
        if ($value instanceof Encrypted || preg_match(self::SECRET, $path) === 1) {
            return true;
        }
        try {
            return $this->typePool->isPresent($path, TypePool::TYPE_SENSITIVE);
        } catch (\Throwable) {
            return true;
        }
    }

    private function stored(Value $value): ?string
    {
        $connection = $this->resource->getConnection();
        $stored = $connection->fetchOne(
            $connection->select()
                ->from($this->resource->getTableName('core_config_data'), ['value'])
                ->where('path = ?', (string) $value->getPath())
                ->where('scope = ?', (string) ($value->getScope() ?: 'default'))
                ->where('scope_id = ?', (int) $value->getScopeId())
        );

        return $stored === false ? null : $this->text($stored);
    }

    private function scope(Value $value): string
    {
        $scope = (string) ($value->getScope() ?: 'default');

        return $scope === 'default' ? 'default' : $scope . ' #' . (int) $value->getScopeId();
    }

    private function text(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }
        if (is_array($value)) {
            return (string) json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }

        return is_scalar($value) ? (string) $value : null;
    }

    private function shorten(?string $value): string
    {
        if ($value === null || $value === '') {
            return '';
        }
        $value = preg_replace('/\s+/', ' ', $value) ?? '';

        return mb_strlen($value) > self::SHOWN ? mb_substr($value, 0, self::SHOWN) . '…' : $value;
    }

    private function themeName(?string $id): string
    {
        if ($id === null || $id === '' || !ctype_digit($id)) {
            return (string) __('none');
        }
        $connection = $this->resource->getConnection();
        $row = $connection->fetchRow(
            $connection->select()
                ->from($this->resource->getTableName('theme'), ['theme_title', 'theme_path'])
                ->where('theme_id = ?', (int) $id)
        );

        return is_array($row) ? $row['theme_title'] . ' (' . $row['theme_path'] . ')' : '#' . $id;
    }
}
