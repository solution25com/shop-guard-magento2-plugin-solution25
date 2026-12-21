<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

use Magento\Backend\Setup\ConfigOptionsList as BackendConfigOptionsList;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State as AppState;
use Magento\Framework\Module\Manager as ModuleManager;
use Magento\Store\Model\StoreManagerInterface;
use Solution25\Guard25\Support\Quiet;
use Solution25\Guard25\TwoFactor\Status as TwoFactorStatus;

/**
 * The security scan's checks of the shop's setup, accounts, public files and content.
 *
 * Each check collects facts in the shop and sends them to guard25 cloud (CloudSiteScan), which decides what is a
 * problem and how severe it is, as in guard25 for WordPress and Shopware. Each returns findings:
 * list<array{0: check, 1: key, 2: severity, 3: title, 4: detail, 5: item, 6: item type}>. When guard25 cloud cannot
 * answer, a check returns no findings and error() says why; its earlier findings must then stay open.
 */
class SiteChecks
{
    /** Tags per piece of content and characters per tag sent to guard25 cloud. */
    private const MAX_TAGS = 20;
    private const TAG_CHARS = 6000;

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly ScopeConfigInterface $config,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly AppState $appState,
        private readonly StoreManagerInterface $storeManager,
        private readonly DirectoryList $directories,
        private readonly ModuleManager $modules,
        private readonly TwoFactorStatus $twoFactor,
        private readonly CloudFileScan $cloudScan,
        private readonly CloudSiteScan $siteScan,
        private readonly FindingTexts $texts
    ) {
    }

    /** Rows per query; a check that reaches it saw only part of the shop. */
    public const USER_LIMIT = 500;
    public const CONTENT_LIMIT = 1000;
    public const INTEGRATION_LIMIT = 200;

    /** @var array<string, true> */
    private array $capped = [];

    private ?string $error = null;

    /**
     * Whether the last run of this check stopped at its row limit, so findings it did not see may still exist.
     */
    public function wasCapped(string $check): bool
    {
        return isset($this->capped[$check]);
    }

    /**
     * Why the last check could not ask guard25 cloud, or null when it could.
     */
    public function error(): ?string
    {
        return $this->error;
    }

    /**
     * PHP, Magento mode, HTTPS, admin address, risky settings, file permissions, cron.
     *
     * @return list<array{0: string, 1: string, 2: string, 3: string, 4: string, 5: string, 6: string}>
     */
    public function server(): array
    {
        return $this->ask($this->serverFacts());
    }

    /**
     * @return array<string, mixed>
     */
    public function serverFacts(): array
    {
        $env = rtrim($this->directories->getPath(DirectoryList::CONFIG), '/') . '/env.php';
        $lastCron = $this->lastCronRun();

        return [
            'php' => PHP_VERSION,
            'hosts' => $this->ownHosts(),
            'mode' => $this->mode(),
            'displayErrors' => in_array(strtolower((string) ini_get('display_errors')), ['1', 'on', 'stdout', 'stderr'], true),
            'adminFrontName' => (string) $this->deploymentConfig->get(BackendConfigOptionsList::CONFIG_PATH_BACKEND_FRONTNAME),
            'https' => [
                'secureBaseUrl' => $this->secureBaseUrl(),
                'frontend' => $this->config->isSetFlag('web/secure/use_in_frontend'),
                'admin' => $this->config->isSetFlag('web/secure/use_in_adminhtml'),
            ],
            'settings' => [
                'templateSymlinks' => $this->config->isSetFlag('dev/template/allow_symlink'),
                'formKey' => $this->config->isSetFlag('admin/security/use_form_key'),
                'adminCaptcha' => $this->modules->isEnabled('Magento_Captcha') ? $this->config->isSetFlag('admin/captcha/enable') : null,
                'templateHints' => $this->config->isSetFlag('dev/debug/template_hints_storefront'),
            ],
            'envPermissions' => DIRECTORY_SEPARATOR === '/' && is_file($env) ? fileperms($env) & 0777 : null,
            'autoPrepend' => (string) ini_get('auto_prepend_file'),
            'lastCronAt' => $lastCron === null ? null : gmdate('Y-m-d\TH:i:s\Z', $lastCron),
        ];
    }

    /**
     * Admin accounts and API integrations.
     *
     * @return list<array{0: string, 1: string, 2: string, 3: string, 4: string, 5: string, 6: string}>
     */
    public function users(): array
    {
        return $this->ask($this->userFacts());
    }

    /**
     * @return array<string, mixed>
     */
    public function userFacts(): array
    {
        unset($this->capped['users']);
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('admin_user'), ['user_id', 'username', 'created', 'logdate'])
                ->where('is_active = 1')
                ->limit(self::USER_LIMIT)
        );
        if (count($rows) >= self::USER_LIMIT) {
            $this->capped['users'] = true;
        }
        $twoFactorModule = $this->twoFactor->moduleEnabled();
        $missing = [];
        if ($twoFactorModule) {
            foreach ($this->twoFactor->missing() as $user) {
                $missing[(int) $user['user_id']] = true;
            }
        }
        $admins = [];
        foreach ($rows as $row) {
            $id = (int) $row['user_id'];
            $admins[] = [
                'id' => $id,
                'username' => (string) $row['username'],
                'createdAt' => self::iso($row['created'] ?? null),
                'lastLoginAt' => self::iso($row['logdate'] ?? null),
                'twoFactor' => $twoFactorModule ? !isset($missing[$id]) : null,
            ];
        }
        $integrations = [];
        foreach ($this->integrations() as $row) {
            $integrations[] = [
                'id' => (int) $row['integration_id'],
                'name' => (string) $row['name'],
                'createdAt' => self::iso($row['created_at'] ?? null),
                'fullAccess' => (int) $row['full_access'] === 1,
            ];
        }

        return ['admins' => $admins, 'twoFactorModule' => $twoFactorModule, 'integrations' => $integrations];
    }

    /**
     * Files that should never be reachable on a web server: in pub/, pub/media/ and the Magento folder.
     *
     * @return list<array{0: string, 1: string, 2: string, 3: string, 4: string, 5: string, 6: string}>
     */
    public function publicFiles(): array
    {
        return $this->ask($this->publicFileFacts());
    }

    /**
     * The names in pub/, pub/media/ and the Magento folder (not deeper).
     *
     * @return array{publicEntries: list<array{path: string, type: string}>}
     */
    public function publicFileFacts(): array
    {
        $root = rtrim($this->directories->getRoot(), '/') . '/';
        $entries = [];
        foreach (['pub', 'pub/media', ''] as $place) {
            $names = Quiet::call(static fn () => scandir($root . $place));
            foreach ($names === false ? [] : $names as $name) {
                if ($name === '.' || $name === '..' || count($entries) >= 3000) {
                    continue;
                }
                $relative = ($place === '' ? '' : $place . '/') . $name;
                $entries[] = ['path' => $relative, 'type' => is_dir($root . $relative) ? 'dir' : 'file'];
            }
        }

        return ['publicEntries' => $entries];
    }

    /**
     * Scripts injected where Magecart attacks hide them: HTML head/footer settings, CMS blocks and pages,
     * email templates, widgets and any other setting.
     *
     * @return list<array{0: string, 1: string, 2: string, 3: string, 4: string, 5: string, 6: string}>
     */
    public function content(): array
    {
        $candidates = $this->contentCandidates();
        $this->error = null;
        if ($candidates === []) {
            return [];
        }
        $content = [];
        foreach ($candidates as $key => [$where, $item, $html]) {
            [$type, $id] = explode(':', $key, 2);
            $content[] = ['type' => $type, 'id' => $id, 'label' => mb_substr($item, 0, 300), 'tags' => self::tags($html)];
        }
        $found = [];
        $malware = $this->cloudContentIssues($candidates);
        foreach ($malware as $key => [$severity, $name]) {
            $found[$key] = ['content', $key, $severity, (string) __('%1 in %2', $name, $candidates[$key][0]), (string) __('Injected scripts steal card data at checkout or send visitors to scam sites. They are often hidden in Content → Design → Configuration (HTML Head, Footer), CMS blocks and widgets. If nobody on your team added it, remove it, change all admin passwords and check the admin accounts.'), $candidates[$key][1], self::contentItemType($key)];
        }
        $where = static fn (string $key): string => $candidates[$key][0] ?? '';
        foreach ($this->ask(['hosts' => $this->ownHosts(), 'content' => $content], $where) as $finding) {
            $key = $finding[1];
            if (!isset($found[$key]) || self::rank($finding[2]) < self::rank($found[$key][2])) {
                $found[$key] = $finding;
            }
        }

        return array_values($found);
    }

    /**
     * Rows that contain a script, iframe, refresh or javascript: URL, keyed by finding key ("block:12").
     *
     * @return array<string, array{0: string, 1: string, 2: string}> where, item, HTML
     */
    public function contentCandidates(): array
    {
        unset($this->capped['content']);
        $connection = $this->resource->getConnection();
        $like = static fn (string $column): string => "({$column} LIKE '%<script%' OR {$column} LIKE '%<iframe%' OR {$column} LIKE '%http-equiv%' OR {$column} LIKE '%javascript:%'"
            . " OR {$column} LIKE '%&lt;script%' OR {$column} LIKE '%&lt;iframe%')";
        $sources = [
            ['core_config_data', ['config_id', 'path', 'scope', 'scope_id', 'value'], 'value', static fn (array $r): array => ['setting:' . $r['config_id'], (string) __('the setting %1 (%2 %3)', $r['path'], $r['scope'], $r['scope_id']), (string) $r['path']]],
            ['cms_block', ['block_id', 'identifier', 'title', 'content'], 'content', static fn (array $r): array => ['block:' . $r['block_id'], (string) __('the CMS block "%1"', $r['title'] ?: $r['identifier']), 'block ' . $r['identifier']]],
            ['cms_page', ['page_id', 'identifier', 'title', 'content'], 'content', static fn (array $r): array => ['page:' . $r['page_id'], (string) __('the CMS page "%1"', $r['title'] ?: $r['identifier']), 'page ' . $r['identifier']]],
            ['email_template', ['template_id', 'template_code', 'template_text'], 'template_text', static fn (array $r): array => ['email:' . $r['template_id'], (string) __('the email template "%1"', $r['template_code']), 'email ' . $r['template_code']]],
            ['widget_instance', ['instance_id', 'title', 'widget_parameters'], 'widget_parameters', static fn (array $r): array => ['widget:' . $r['instance_id'], (string) __('the widget "%1"', $r['title']), 'widget ' . $r['title']]],
        ];
        $candidates = [];
        foreach ($sources as [$table, $columns, $column, $describe]) {
            if (!$connection->isTableExists($this->resource->getTableName($table))) {
                continue;
            }
            $rows = $connection->fetchAll(
                $connection->select()->from($this->resource->getTableName($table), $columns)->where($like($column))->limit(self::CONTENT_LIMIT)
            );
            if (count($rows) >= self::CONTENT_LIMIT) {
                $this->capped['content'] = true;
            }
            foreach ($rows as $row) {
                [$key, $where, $item] = $describe($row);
                $candidates[$key] = [$where, $item, self::withPageBuilderHtml((string) $row[$column])];
            }
        }

        return $candidates;
    }

    /**
     * Page Builder's "HTML Code" element stores its HTML entity-encoded and the storefront decodes it, so the decoded
     * HTML of those elements is added for the check. Other encoded text stays as it is: the storefront shows it as text.
     */
    public static function withPageBuilderHtml(string $html): string
    {
        if (!str_contains($html, 'data-content-type="html"')
            || preg_match_all('#<div\b[^>]*data-content-type="html"[^>]*>(.*?)</div>#is', $html, $matches) < 1) {
            return $html;
        }
        foreach ($matches[1] as $encoded) {
            if (str_contains($encoded, '&lt;')) {
                $html .= "\n" . html_entity_decode($encoded, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            }
        }

        return $html;
    }

    /**
     * The tags guard25 cloud classifies: scripts with their code, iframes, meta tags and tags with event handlers or
     * javascript: URLs.
     *
     * @return list<string>
     */
    public static function tags(string $html): array
    {
        $patterns = [
            '#<script\b[^>]*>.*?(?:</script\s*>|$)#is',
            '#<iframe\b[^>]*>#i',
            '#<meta\b[^>]*>#i',
            '#<[a-z][a-z0-9-]*\b[^>]*?[\s"\'/]on[a-z]{3,30}\s*=[^>]*>#i',
            '#<[a-z][a-z0-9-]*\b[^>]*javascript\s*:[^>]*>#i',
        ];
        $tags = [];
        foreach ($patterns as $pattern) {
            if (preg_match_all($pattern, $html, $matches, PREG_OFFSET_CAPTURE) > 0) {
                foreach ($matches[0] as [$tag, $offset]) {
                    $tags[$offset] = mb_strcut($tag, 0, self::TAG_CHARS);
                }
            }
        }
        ksort($tags);

        return array_slice(array_values(array_unique($tags)), 0, self::MAX_TAGS);
    }

    /**
     * Sends facts to guard25 cloud and turns its answer into findings.
     *
     * @param array<string, mixed> $facts
     * @param (callable(string): string)|null $where Content findings: where the script is, by finding key.
     * @return list<array{0: string, 1: string, 2: string, 3: string, 4: string, 5: string, 6: string}>
     */
    private function ask(array $facts, ?callable $where = null): array
    {
        $this->error = null;
        $answer = $this->siteScan->scan($facts);
        if (is_string($answer)) {
            $this->error = $answer;

            return [];
        }
        $found = [];
        foreach ($answer as $finding) {
            $text = $this->texts->text($finding['id'], $finding['params'], $where === null ? '' : $where($finding['key']));
            if ($text === null) {
                $text = [
                    (string) __('Security problem found: %1', $finding['id']),
                    (string) __('Update guard25 to see the advice for this problem.'),
                ];
            }
            $check = in_array($finding['check'], ['server', 'users', 'public_files', 'content'], true) ? $finding['check'] : 'server';
            $found[] = [$check, $finding['key'], $finding['severity'], $text[0], $text[1], $finding['item'], $finding['itemType']];
        }

        return $found;
    }

    /**
     * Position of a severity in Findings::ORDER (0 is the worst); unknown severities come last.
     */
    private static function rank(string $severity): int
    {
        $rank = array_search($severity, Findings::ORDER, true);

        return $rank === false ? count(Findings::ORDER) : (int) $rank;
    }

    private static function contentItemType(string $key): string
    {
        return str_starts_with($key, 'setting:') ? 'setting' : 'content';
    }

    private static function iso(mixed $value): ?string
    {
        if (!is_string($value) || $value === '') {
            return null;
        }
        $time = strtotime($value . ' UTC');

        return $time === false ? null : gmdate('Y-m-d\TH:i:s\Z', $time);
    }

    /**
     * The worst malware hit guard25 cloud finds in each piece of content, sent as if it were a script of the shop's
     * own. Empty when the plan has no malware scan or guard25 cloud cannot answer.
     *
     * @param array<string, array{0: string, 1: string, 2: string}> $candidates
     * @return array<string, array{0: string, 1: string}>
     */
    private function cloudContentIssues(array $candidates): array
    {
        $files = [];
        $keys = [];
        foreach ($candidates as $key => $candidate) {
            $path = 'content/' . str_replace(':', '-', $key) . '.js';
            $keys[$path] = $key;
            $files[$path] = ['size' => strlen($candidate[2]), 'sha256' => hash('sha256', $candidate[2]), 'unknownJs' => true];
        }
        $result = $this->cloudScan->scan($files, static fn (string $path): ?string => isset($keys[$path]) ? $candidates[$keys[$path]][2] : null);
        if (is_string($result)) {
            return [];
        }
        $issues = [];
        foreach ($result['findings'] as $path => $findings) {
            $key = $keys[$path] ?? null;
            if ($key === null) {
                continue;
            }
            foreach ($findings as $finding) {
                $rank = array_search($finding['severity'], Findings::ORDER, true);
                $worse = !isset($issues[$key]) || ($rank !== false && $rank < array_search($issues[$key][0], Findings::ORDER, true));
                if ($finding['id'] === 'signature' && $worse) {
                    $issues[$key] = [$finding['severity'], $finding['name'] !== '' ? $finding['name'] : (string) __('Malicious script')];
                }
            }
        }

        return $issues;
    }

    /**
     * @return list<string>
     */
    private function ownHosts(): array
    {
        $hosts = [];
        try {
            foreach ($this->storeManager->getStores(true) as $store) {
                foreach ([false, true] as $secure) {
                    $host = parse_url((string) $store->getBaseUrl(\Magento\Framework\UrlInterface::URL_TYPE_WEB, $secure), PHP_URL_HOST);
                    if (is_string($host) && $host !== '') {
                        $hosts[strtolower($host)] = true;
                    }
                }
            }
        } catch (\Throwable) {
            // No stores: nothing is own.
        }

        return array_keys($hosts);
    }

    private function secureBaseUrl(): string
    {
        try {
            return (string) $this->storeManager->getDefaultStoreView()?->getBaseUrl(\Magento\Framework\UrlInterface::URL_TYPE_WEB, true);
        } catch (\Throwable) {
            return '';
        }
    }

    private function mode(): string
    {
        try {
            return $this->appState->getMode();
        } catch (\Throwable) {
            return '';
        }
    }

    private function lastCronRun(): ?int
    {
        $connection = $this->resource->getConnection();
        $last = $connection->fetchOne(
            $connection->select()->from($this->resource->getTableName('cron_schedule'), [new \Zend_Db_Expr('MAX(finished_at)')])
        );

        return is_string($last) && $last !== '' ? (strtotime($last . ' UTC') ?: null) : null;
    }

    /**
     * Active integrations, with whether their role allows everything.
     *
     * @return list<array<string, mixed>>
     */
    private function integrations(): array
    {
        $connection = $this->resource->getConnection();
        if (!$connection->isTableExists($this->resource->getTableName('integration'))) {
            return [];
        }
        $select = $connection->select()
            ->from(['i' => $this->resource->getTableName('integration')], ['integration_id', 'name', 'created_at'])
            ->joinLeft(
                ['r' => $this->resource->getTableName('authorization_role')],
                'r.user_id = i.integration_id AND r.user_type = ' . \Magento\Authorization\Model\UserContextInterface::USER_TYPE_INTEGRATION,
                []
            )
            ->joinLeft(
                ['ru' => $this->resource->getTableName('authorization_rule')],
                "ru.role_id = r.role_id AND ru.resource_id = 'Magento_Backend::all' AND ru.permission = 'allow'",
                ['full_access' => new \Zend_Db_Expr('MAX(ru.rule_id IS NOT NULL)')]
            )
            ->where('i.status = ?', 1)
            ->group(['i.integration_id', 'i.name', 'i.created_at'])
            ->limit(self::INTEGRATION_LIMIT);
        $rows = $connection->fetchAll($select);
        if (count($rows) >= self::INTEGRATION_LIMIT) {
            $this->capped['users'] = true;
        }

        return $rows;
    }
}
