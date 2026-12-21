<?php

declare(strict_types=1);

namespace Solution25\Guard25\Scan;

/**
 * Titles and advice of the security scan findings guard25 cloud returns (CloudSiteScan). guard25 cloud decides what is
 * a problem and how severe it is; the texts are translated here.
 */
class FindingTexts
{
    /**
     * Title and advice of a finding, or null for an ID this version does not know.
     *
     * @param array<string, string> $params
     * @param string $where Content findings: where the script is, e.g. 'the CMS block "Footer"'.
     * @return array{0: string, 1: string}|null
     */
    public function text(string $id, array $params, string $where = ''): ?array
    {
        $p = static fn (string $name): string => $params[$name] ?? '';
        $place = $p('place') === 'root' ? (string) __('the Magento folder') : $p('place') . '/';
        $rootNote = $p('place') === 'root'
            ? ' ' . __('It is in the Magento folder: public when the web server serves that folder instead of pub/, and readable by everyone with server access.')
            : '';
        $publicFile = fn (string $title, string $detail): array => [(string) __('%1 in %2', $title, $place), $detail . $rootNote];
        $injected = (string) __('Injected scripts steal card data at checkout or send visitors to scam sites. They are often hidden in Content → Design → Configuration (HTML Head, Footer), CMS blocks and widgets. If nobody on your team added it, remove it, change all admin passwords and check the admin accounts.');
        $newAccount = (string) __('Attackers create administrator accounts to keep access. If nobody on your team created it, deactivate it now (System → Permissions → All Users) and change all passwords.');

        return match ($id) {
            'server.php_end_of_life' => [
                (string) __('PHP %1 gets no security updates any more', $p('version')),
                (string) __('Security holes found in this PHP version are not fixed. Ask your host to switch to a PHP version your Magento release supports and that still gets security updates.'),
            ],
            'server.php_end_of_life_soon' => [
                (string) __('PHP %1 security support ends on %2', $p('version'), $p('until')),
                (string) __('Plan the switch to a newer PHP version that your Magento release supports with your host.'),
            ],
            'server.developer_mode' => [
                (string) __('Magento runs in developer mode'),
                (string) __('Developer mode shows error details and file paths to visitors and is slow. Switch to production mode: bin/magento deploy:mode:set production.'),
            ],
            'server.display_errors' => [
                (string) __('PHP shows error messages to visitors'),
                (string) __('display_errors is on, which tells attackers file paths and versions. Ask your host to switch it off for the shop.'),
            ],
            'server.admin_path' => [
                (string) __('The admin address is easy to guess (/%1)', $p('frontName')),
                (string) __('Bots try /admin first. Set a unique admin address: bin/magento setup:config:set --backend-frontname="<your own name>".'),
            ],
            'server.https' => [
                (string) __('The shop or the admin does not use HTTPS everywhere'),
                (string) __('Passwords and customer data travel unencrypted. Set an https:// secure base URL and switch on "Use Secure URLs on Storefront" and "in Admin" (Stores → Configuration → General → Web → Base URLs (Secure)).'),
            ],
            'server.template_symlinks' => [
                (string) __('Templates may be loaded through symlinks'),
                (string) __('This setting has been abused to run uploaded files as templates. Switch it off: bin/magento config:set dev/template/allow_symlink 0.'),
            ],
            'server.form_key' => [
                (string) __('Secret keys in admin URLs are switched off'),
                (string) __('Without them, a link on another site can make a logged-in administrator change settings (CSRF). Switch on "Add Secret Key to URLs" (Stores → Configuration → Advanced → Admin → Security).'),
            ],
            'server.admin_captcha' => [
                (string) __('No CAPTCHA on the admin login'),
                (string) __('guard25 blocks IP addresses after failed logins; a CAPTCHA also slows down attacks from many addresses. Switch it on under Stores → Configuration → Advanced → Admin → CAPTCHA.'),
            ],
            'server.template_hints' => [
                (string) __('Template hints are shown on the storefront'),
                (string) __('They show visitors the file paths of your theme and modules. Switch them off: bin/magento dev:template-hints:disable.'),
            ],
            'server.env_writable' => [
                (string) __('app/etc/env.php can be changed by every user on the server'),
                (string) __('It holds the database password and the encryption key. Set its permissions to 640 or 600.'),
            ],
            'server.env_readable' => [
                (string) __('app/etc/env.php can be read by every user on the server'),
                (string) __('It holds the database password and the encryption key. Set its permissions to 640 or 600.'),
            ],
            'server.auto_prepend' => [
                (string) __('PHP runs a file before every request'),
                (string) __('auto_prepend_file points to %1. Firewalls do this, and so does malware. Make sure you know this file.', $p('file')),
            ],
            'server.cron_never' => [
                (string) __('Magento cron is not running'),
                (string) __('No cron job has run yet. Without cron, scheduled scans, cloud updates, log cleanup and many Magento tasks stop. Set it up: bin/magento cron:install.'),
            ],
            'server.cron_stopped' => [
                (string) __('Magento cron is not running'),
                (string) __('The last cron job finished %1 (UTC). Without cron, scheduled scans, cloud updates, log cleanup and many Magento tasks stop.', $p('since')),
            ],
            'users.guessable_name' => [
                (string) __('Administrator with the guessable name "%1"', $p('username')),
                (string) __('Attacks try this name first. Create an administrator with a personal name, then deactivate or delete this account.'),
            ],
            'users.new_admin' => [(string) __('New administrator this week: %1', $p('username')), $newAccount],
            'users.unused' => [
                (string) __('Unused administrator account: %1', $p('username')),
                (string) __('This account has not logged in for 90 days or never. Unused accounts are a way in that nobody watches. Deactivate it.'),
            ],
            'users.many_admins' => [
                (string) __('%1 active administrators', $p('count')),
                (string) __('Every administrator account is a way in. Give people a role with only the parts of the admin they need.'),
            ],
            'users.two_factor_off' => [
                (string) __('Two-factor login for administrators is switched off'),
                (string) __('A stolen password is enough to take over the admin. Switch Magento_TwoFactorAuth on: bin/magento module:enable Magento_TwoFactorAuth && bin/magento setup:upgrade.'),
            ],
            'users.two_factor_missing' => [
                (string) __('Administrator without two-factor login: %1', $p('username')),
                (string) __('A stolen password is enough to take this account over. The administrator sets it up at the next login.'),
            ],
            'integrations.full_access' => [
                (string) __('API integration with access to everything: %1', $p('name')),
                (string) __('Whoever holds its access token can read customers and orders and change the whole shop. Limit it to the resources it needs (System → Extensions → Integrations), or delete it if it is no longer used.'),
            ],
            'integrations.new' => [
                (string) __('New API integration this week: %1', $p('name')),
                (string) __('Attackers add integrations to keep API access. If nobody on your team created it, delete it now (System → Extensions → Integrations).'),
            ],
            'public_files.vcs' => [
                (string) __('Version control folder in the web folder'),
                (string) __('Attackers download these folders to get the full source code and often passwords. Delete it from the server or block it in the web server.'),
            ],
            'public_files.config_copy' => $publicFile((string) __('Copy of the Magento configuration'), (string) __('Copies are not run as PHP, so the browser shows the database password and the encryption key. Delete it now, change the database password and rotate the encryption key.')),
            'public_files.env' => $publicFile((string) __('Environment file'), (string) __('.env files usually hold passwords and API keys. Move it out of the web folder or delete it.')),
            'public_files.auth_json' => $publicFile((string) __('Composer credentials (auth.json)'), (string) __('It holds your Magento Marketplace keys. It does not belong on a public web server: move it out of the web folder.')),
            'public_files.database_backup' => $publicFile((string) __('Database backup'), (string) __('Anyone who guesses the name downloads your whole database: customers, orders, password hashes. Move it out of the web folder.')),
            'public_files.site_backup' => $publicFile((string) __('Shop backup'), (string) __('A downloadable backup contains app/etc/env.php and the database. Move it out of the web folder.')),
            'public_files.php_info' => $publicFile((string) __('PHP information or test page'), (string) __('Pages like this tell attackers your exact server setup. Delete it.')),
            'public_files.adminer' => $publicFile((string) __('Database tool (Adminer)'), (string) __('Adminer gives full database access to anyone with the password and is attacked constantly. Delete it.')),
            'public_files.log' => $publicFile((string) __('Log file'), (string) __('Logs leak file paths, module names and sometimes customer data. Delete it and log outside the web folder.')),
            'content.obfuscated_script' => [(string) __('%1 in %2', __('Obfuscated script'), $where), $injected],
            'content.hidden_iframe' => [(string) __('%1 in %2', __('Hidden iframe'), $where), $injected],
            'content.redirect' => [(string) __('%1 in %2', __('Redirect to another site'), $where), $injected],
            'content.foreign_script' => [(string) __('%1 in %2', __('Script from another site'), $where), $injected],
            default => null,
        };
    }
}
