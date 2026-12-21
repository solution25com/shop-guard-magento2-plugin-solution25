# guard25 for Magento 2

`Solution25_Guard25` protects the logins, admin and files of a Magento 2 shop. It is the Magento version of the
guard25 WooCommerce plugin, in one module. The features a shop gets depend on its guard25 plan.

| | Free | Basic | Pro | Enterprise |
|---|:-:|:-:|:-:|:-:|
| IP blocking against password guessing (admin, storefront, REST, GraphQL) | ✓ | ✓ | ✓ | ✓ |
| Two-factor login additions: recovery codes, wrong-code pause, reset, status | ✓ | ✓ | ✓ | ✓ |
| Firewall with its built-in rules, inside Magento and before Magento | ✓ | ✓ | ✓ | ✓ |
| Configuration lock | ✓ | ✓ | ✓ | ✓ |
| Activity log in the shop | ✓ | ✓ | ✓ | ✓ |
| Guessable admin passwords (checked in the shop during full scans) | ✓ | ✓ | ✓ | ✓ |
| Emails to an administrator about their own account | ✓ | ✓ | ✓ | ✓ |
| Leaked passwords, malware scan, activity history on guard25 cloud, firewall rule updates from guard25 cloud | | ✓ | ✓ | ✓ |
| Security scan, email alerts, vulnerability alerts, security reports, uptime monitoring | | | ✓ | ✓ |
| Cloud check of suspicious files, off-site alerts, IP reputation feed | | | | ✓ |

guard25 for Magento is its own product on guard25 cloud (`guard25-magento`), with license keys of the form
`S25-MG-XXXXXX-XXXXXX-XXXXXX-XXXXXX`. Keys bought for guard25 for Shopware or WordPress are refused. The table shows the
plans as shipped; plans, prices and their features live on guard25 cloud and reach the shop at every check-in, so a
plan change needs no module update. The **License** page lists the plan's features and every piece of data each one
sends.

IP blocking, the two-factor additions, the firewall, the configuration lock, the activity log and the guessable password
check work without a license and never contact guard25 cloud. As in guard25 for WordPress, everything a license adds runs on guard25 cloud.

## Requirements

- Magento Open Source or Adobe Commerce **2.4.6 or later**, on PHP 8.2 or later with `ext-sodium`. Tested on
  Magento Open Source 2.4.9 with PHP 8.4.

  | Magento | PHP | guard25 |
  |---|---|---|
  | 2.3.x and older | 7.x | Not supported |
  | 2.4.0 – 2.4.5 | 7.3 – 8.1 | Not supported (PHP too old) |
  | 2.4.6 | 8.1, 8.2 | Supported on PHP 8.2 only, tested on PHP 8.2 |
  | 2.4.7 | 8.1, 8.2, 8.3 | Supported on PHP 8.2 and 8.3, not yet tested |
  | 2.4.8 | 8.2, 8.3, 8.4 | Supported, tested on PHP 8.3 |
  | 2.4.9 | 8.3, 8.4, 8.5 | Supported, tested on PHP 8.4 |

- Magento cron must run. Without cron there are no license check-ins, cloud sync, automatic scans or alerts.
- `Magento_TwoFactorAuth` is needed for the two-factor features. guard25 builds on Magento's own two-factor login
  and does not replace it.

### Editions and platforms

| Platform | Works | Notes |
|---|---|---|
| Magento Open Source 2.4.6+ | Yes | Tested on 2.4.9. |
| Adobe Commerce, self-hosted, 2.4.6+ | Yes | Contains every Open Source module guard25 uses. Not yet tested. |
| Adobe Commerce Cloud | Yes, one limit | The code is read-only, so **Firewall before Magento** cannot switch itself on: add `auto_prepend_file` to the deployment as the Firewall page shows. Pages served from the Fastly cache never reach the firewall; logins, the account, the cart, the checkout and the APIs always do. Not yet tested. |
| Mage-OS | Very likely | Same code and modules as Magento Open Source. Not yet tested. |
| Hyvä, Luma or custom themes; headless and PWA storefronts | Yes | guard25 works on the server (logins, REST and GraphQL, admin, files), not in the theme. |

Parts of guard25 do not apply when:

- **Adobe IMS admin login** is used on Adobe Commerce: Adobe handles the admin login and its two-factor login, so
  guard25 does not count those admin logins or add its two-factor features to them. Customer logins, the APIs, the
  firewall, the scan and the activity log keep working.
- **`Magento_TwoFactorAuth` is switched off:** the two-factor features are unavailable; everything else works.
- **Magento cron does not run:** no license check-ins, automatic scans, alerts or firewall log imports.

## Install

```bash
bin/magento module:enable Solution25_Guard25
bin/magento setup:upgrade
bin/magento setup:di:compile        # production mode
bin/magento setup:static-content:deploy  # production mode
bin/magento cache:flush
```

Then open **guard25 → License** in the admin, or run:

```bash
bin/magento guard25:license activate --stdin
```

The license key is read from standard input, so it never appears in the shell history or the process list.

## Admin pages

All pages are under **guard25** in the admin menu. Each page has its own ACL resource under
`Solution25_Guard25::guard25`, so the pages can be given to roles one by one.

| Page | What it does |
|---|---|
| Dashboard | Protection state at a glance: failed logins, blocked IPs, new-IP logins, scan, firewall, configuration lock, vulnerabilities, 2FA and services |
| Scan | Security scan (server setup, file changes, public files, malware, content injection, passwords, vulnerabilities, users and API keys); findings can be ignored |
| Firewall | The firewall before Magento and the in-app firewall; rules are signed by guard25 cloud |
| Blocked IPs | Blocked addresses and failed-login counters; block and unblock by hand |
| Settings | IP blocking, IP source and trusted proxies, log retention, leaked passwords, automatic scans, off-site copy, email alerts |
| Activity Log | Security events with user, IP and details; filter and search |
| License | Install, check or disconnect the license; plan, features and the data each one sends |
| Two-factor login | Who has two-factor login, recovery codes left, reset for a lost phone |

## Features

The screenshots below were taken on a development shop with the top license, while the configuration lock was on.

### Dashboard

The state of every protection on one page:
- a red banner when the scan found critical problems;
- failed logins and logins from new IP addresses in the last 24 hours, and the IPs blocked now;
- a card per protection: scan, firewall, configuration lock, known vulnerabilities, login protection, leaked
  passwords and two-factor login;
- your own IP address, to put on the allowlist;
- the latest entries of the activity log.

Cards for features outside the plan say so, with a link to the plan.

![Dashboard](docs/images/dashboard.png)

### IP blocking against password guessing (free)

Failed logins are counted on:
- the admin login and the admin REST token;
- the customer login on the storefront;
- customer tokens over REST and GraphQL.

After 3 failed logins within 15 minutes (both adjustable), the address is blocked for 1 hour (5 minutes up to
permanently). You choose what a blocked IP loses: the whole shop, or only the logins.

A successful login does not reset the count: anyone can log in to an account of their own between guesses. The
count runs out with the time window instead. An address that is already blocked keeps its block; a block set by hand
is never shortened by new failures.

The settings also hold:
- an allowlist of addresses and ranges (CIDR) that are never blocked;
- where the visitor's IP is read from, for shops behind a proxy, load balancer, Varnish or CDN, with the trusted
  proxies. When trusted proxies are set, the chosen header is only believed from them, so a visitor who reaches the
  server directly cannot choose their own address.

![IP blocking settings](docs/images/settings-ip-blocking.png)

**Blocked IPs** lists the blocked addresses, with reason, expiry and the requests refused since. A second tab lists
addresses with failed logins that are not blocked yet. Addresses can be blocked by hand (with a duration and a
reason) and unblocked.

![Blocked IPs](docs/images/blocked-ips.png)

### Two-factor login (free)

guard25 builds on Magento's own two-factor login (`Magento_TwoFactorAuth`), which every admin must use. It adds:
- 10 single-use recovery codes per admin, for a lost phone. They are shown once and stored only as keyed hashes;
- wrong codes count towards IP blocking, and after 10 wrong codes an account's codes are refused for 15 minutes;
- removing two-factor login from an admin who lost both phone and codes;
- a status list of who has it set up and how many recovery codes are left, also as a column in
  **System → All Users**.

Every two-factor event is logged. When `Magento_TwoFactorAuth` is switched off, which is the case on the shop in the
screenshot, the page says so and shows the command that switches it on. The dashboard and the scan say so too.

![Two-factor login switched off](docs/images/two-factor.png)

### Firewall

The firewall is free. Its built-in rules stop attacks in the address; with a license, guard25 cloud also sends
signed rule updates (probe paths and scanner user agents). The firewall stops:
- blocked addresses;
- known attacking addresses at the logins (IP reputation feed);
- probes for `.env`, `.git`, backups, web shells, database tools and other files a Magento shop does not have,
  and known vulnerability scanners. Each probe counts like a failed login;
- PHP files in `pub/media` and `pub/static`;
- attacks in the address, such as path traversal, PHP wrappers, SQL injection and script injection.

It runs inside Magento, or before Magento loads once **Firewall before Magento** is switched on (see below). The
page lists the requests it stopped recently.

![Firewall](docs/images/firewall.png)

### Security scan

The scan covers five areas:
- **Files:** malware signatures, PHP files where only media belongs, Magento files that differ from the official
  release, and new or changed PHP and JavaScript files. All of it runs on guard25 cloud, as in guard25 for WordPress
  and Shopware: the shop sends the path, size and SHA-256 of each file that can carry code, and sends a file's content
  only when guard25 cloud has not checked that fingerprint before (from any shop). Never the content of files with
  credentials or customer data (`app/etc/env.php`, `app/etc/config.php`, `auth.json`, `.env` files, keys and
  certificates, database dumps and CSV exports), and of other non-script files only when they contain `<?` or a
  script tag; guard25 cloud refuses to ask for those files too. For Magento's own files (those in
  `vendor/magento/magento2-base`) it also sends their MD5, which guard25 cloud compares with the official Magento
  release from GitHub; while that release cannot be loaded, with the shop's copy in vendor/. guard25 cloud keeps the
  fingerprints of the shop's PHP and JavaScript files to find new and changed ones after the first complete full
  scan. That history is not in the shop's database or files, so deleting or editing them does not erase it. The
  module itself contains no signatures and no checksums.
- **Cloud threat check:** SHA-256 fingerprints of suspicious files are compared with guard25 cloud's malware
  intelligence. No file content is sent for it.
- **Setup (on guard25 cloud):** PHP version, Magento mode, HTTPS, admin address, risky settings, cron, exposed backups
  and configuration copies, admin accounts, two-factor login and API integrations. The shop sends the facts (settings,
  administrator usernames and dates, file names in `pub/`, `pub/media/` and the Magento folder, and the script, iframe
  and meta tags of its content); guard25 cloud decides what is a problem, as in guard25 for WordPress and Shopware.
  When guard25 cloud cannot answer, the scan says which checks did not run and keeps their earlier findings open.
- **Guessable admin passwords (free):** full scans test every active administrator's password hash against the
  passwords attackers try first and against the person's own names. This runs in the shop, because password hashes
  never leave it.
- **Injected scripts (security scan, on guard25 cloud):** scripts injected into settings, CMS blocks and pages, email
  templates and widgets (Magecart).
- **Known vulnerabilities:** the installed Composer packages (Magento, extensions, libraries) are checked against
  known advisories.

Each problem says what to do about it. Problems can be ignored, and a problem the next scan no longer finds is
marked fixed. A check that stops at its row limit (more than 1,000 matches in one table, 500 administrators or 200
integrations) says so in the scan's coverage notes and leaves its earlier problems open, because they may be among
the rows it did not read. With **Automatic scans** on, a full scan runs every day and a quick scan every hour.

![Security scan](docs/images/scan.png)

![Scan settings](docs/images/settings-scan.png)

### Leaked passwords

New admin and customer passwords are checked against known data breaches. Only the first 5 characters of the
password's SHA-1 hash leave the shop (k-anonymity), and the match is made in the shop.
- **Admins:** a leaked new password is refused. An admin whose current password turns out to be leaked can only
  reach their account settings until they change it.
- **Customers** (optional): leaked passwords are refused at registration and password change, and customers are
  warned at login.

`bin/magento guard25:passwords audit` also lists admins with guessable passwords.

![Leaked password settings](docs/images/settings-leaked-passwords.png)

### Activity log and off-site copy

guard25 records security events in the shop's database, with time, user, IP address and details. This includes:
- logins, failed logins and logins from new IP addresses;
- blocks and unblocks;
- two-factor events;
- new, changed and deleted admins, roles, integrations and access tokens;
- configuration changes with the old and new value;
- module, package and theme changes;
- scans, firewall stops and license changes.

The log can be filtered by severity and event, and searched. Old entries are deleted after 90 days (7 to 365). The
log in the shop is free and needs no license.

With a license, the **off-site copy** sends every new entry to guard25 cloud within a minute, where an attacker on the
shop cannot delete it, and keeps it for a year. Switching the copy off is itself sent as the last entry. With off-site
alerts (Enterprise), guard25 cloud also emails critical events, including the copy being switched off.

![Activity log](docs/images/activity.png)

![Activity log settings](docs/images/settings-activity-log.png)

### Email alerts

Serious events are emailed to up to 10 recipients within a minute, by default those of high and critical
severity, plus a weekly summary on Monday morning. As in guard25 for WordPress, guard25 cloud sends these emails
(`POST /v1/alerts`): the shop hands over the subject and text, and guard25 cloud mails the alert recipients the
shop reports at its hourly check (or the license owner when there are none). guard25 cloud sends at most one email
per kind of event per hour (adjustable) and says in the next one how many it held back. Alerts it cannot take are
tried again by cron up to 5 times.

Admins can also be told about their own account: a login from a new IP address, a password change, a used
recovery code, or removed two-factor login. These notes are free and are sent by the shop's own mail.

`bin/magento guard25:alerts test` sends a test email through guard25 cloud.

![Email alert settings](docs/images/settings-email-alerts.png)

### Configuration lock

While the lock is on, guard25's settings and Magento's security settings cannot be changed from the browser, not
even by a full administrator. They are unlocked for a set time on the server only. Details are in the
[Configuration lock](#configuration-lock) section below.

![Settings while locked](docs/images/settings-locked.png)

### License and guard25 cloud services

The License page shows:
- the plan, its status and how many shops it covers;
- every feature of the plan and whether it is on;
- exactly what each feature sends to guard25 cloud: never passwords, orders or the content of files with credentials;
- the state of the services guard25 cloud runs for the shop: uptime monitoring, off-site log, off-site
  alerts, security reports, vulnerability alerts and IP reputation feed;
- without an active license, the plan cards (name, price, what each plan adds), loaded from guard25 cloud;
- links to the Terms of Use and the privacy information of solution25, in the admin language (German or English).

![License](docs/images/license.png)

## Command line

| Command | |
|---|---|
| `guard25:license [status\|activate\|check\|reconnect\|deactivate] [--stdin] [--usage-data] [--json]` | License |
| `guard25:ip [list\|block\|unblock] [ip...] [--minutes=1440] [--reason=] [--all] [--attempts] [--json]` | Blocked IPs. `--minutes=0` is permanent |
| `guard25:2fa [list\|reset] [username] [--json]` | Two-factor status, or remove it from one account |
| `guard25:firewall [status\|on\|off\|sync] [--method=user_ini\|htaccess]` | Firewall before Magento |
| `guard25:passwords [list\|audit] [--json]` | Accounts with leaked passwords; admins with guessable passwords |
| `guard25:scan [status\|full\|quick\|findings\|vulnerabilities] [--json]` | Security scan |
| `guard25:alerts [status\|test\|send\|digest\|offsite\|report] [--json]` | Email alerts and cloud services |
| `guard25:unlock [--minutes=30]` / `guard25:lock [--status]` | Configuration lock |

Commands that change something ask for confirmation unless `--yes` is given.

## Cron jobs

| Job | Schedule | |
|---|---|---|
| `guard25_every_minute` | every minute | Send queued alert emails, copy new log entries off-site |
| `guard25_code_change_check` | every 5 minutes | Detect enabled or disabled modules and Composer package changes |
| `guard25_scan` | every 5 minutes | Run the automatic scan when it is due, in steps |
| `guard25_cloud_sync` | every 10 minutes | Firewall rules, IP reputation feed, blocked addresses |
| `guard25_license_check` | hourly | License check-in |
| `guard25_security_report` | hourly | Daily figures for the security report, once a day |
| `guard25_log_retention` | daily | Delete old log entries, sent alerts and stale counters |
| `guard25_weekly_summary` | Monday 07:00 | Weekly summary email |

## Configuration lock

With the configuration lock (free), these cannot be changed from the admin, not even by a full administrator:

- guard25's settings, license, firewall and two-factor resets (guard25's reset and Magento's own reset button on
  the admin user page);
- the Magento settings under `admin/security`, `admin/captcha`, `admin/url`, `twofactorauth`, `recaptcha_backend`,
  `web/secure`, `web/unsecure`, `web/cookie` and `dev`.

Someone who steals an admin session therefore cannot switch the protections off. Every refused change is logged as
a critical event, and emailed when the plan includes email alerts.

To make a change, unlock on the server. The unlock ends by itself:

```bash
bin/magento guard25:unlock --minutes=30
bin/magento guard25:lock          # lock again now
```

`bin/magento config:set` is never locked, because whoever can run it already controls the server.

## Firewall before Magento

The firewall can run before Magento on every PHP request, so attacks are refused before Magento loads. Switch it on
from the Firewall page, or:

```bash
bin/magento guard25:firewall on --method=user_ini   # PHP-FPM (nginx or Apache with FPM): one line in pub/.user.ini
bin/magento guard25:firewall on --method=htaccess   # Apache with mod_php: one line in pub/.htaccess
```

Switching on also creates the loader `guard25-waf.php`. Its config, log and rules live in `var/guard25/`. When the code folder is read-only (Adobe Commerce Cloud, some
container setups), the Firewall page shows the line to add in the deployment instead.

**Emergency switch.** If the firewall ever locks you out, create the file `var/guard25/disabled`. Every request
then passes. Delete the file to switch it on again.

## Emergency switch for IP blocking

If you are blocked from your own admin, add this to `app/etc/env.php`:

```php
'guard25' => [
    'disable_ip_blocking' => true,
],
```

Or unblock the address on the server with `bin/magento guard25:ip unblock <ip>` (or `--all`).

While a protection is switched off, every admin page shows a red **guard25 PROTECTION IS OFF** message.

## Settings in `app/etc/env.php` (developer mode only)

The address (`https://be25guard.solution25.com`) and signing key of guard25 cloud are built in. **In developer mode only**, they can be pointed at
another backend, for example a local one:

```php
'guard25' => [
    'api_url' => 'http://host.docker.internal:8787',
    'api_public_key' => '<base64 Ed25519 public key of that backend>',
    'portal_url' => 'http://localhost:3000/',
],
```

In production mode these values are ignored, so a changed `env.php` cannot send the shop to a fake license server.

## Hosting notes

| Hosting | Effect |
|---|---|
| Full-page cache (Varnish, Fastly, Cloudflare) | Cached pages are served without PHP, so a blocked IP still sees them. Logins, account, cart, checkout and the APIs are not cached, so they stay protected |
| nginx serving static files | Probes for `/.env` or `/.git/…` can be answered by nginx without PHP, so the firewall does not see them |
| Proxy, load balancer or CDN | Choose the header with the visitor's IP under **Settings → IP addresses** and list the proxies, or every visitor shares the proxy's IP |
| Several web servers | `var/guard25/` must exist on every node: share `var/`, or let cron write it on each node |

## Differences from the WooCommerce plugin

- **Two-factor login.** Magento's own two-factor login is always required for every admin and has no optional mode
  or grace period. guard25 adds recovery codes, a pause after 10 wrong codes, the reset and the status list.
- **Plugin lifecycle events.** Modules cannot be enabled from the Magento admin. Module and package changes are
  found by cron within 5 minutes.
- **Vulnerabilities.** Composer packages are checked. Modules in `app/code` have no version, so they are listed as
  not checked.

## Data guard25 stores

All tables start with `guard25_`:

- `state`: license and service state;
- `event`: activity log;
- `ip`: failed logins and blocks;
- `recovery_code`: keyed hashes, never the codes;
- `password_check`: results only, never passwords or hashes;
- `finding`, `scan_file`: scan findings, and size, time and SHA-256 fingerprint of each file so a quick scan knows
  what changed, no file contents (the malware
  check sends some file contents to guard25 cloud, see [Security scan](#security-scan), but stores none);
- `notification`: outbox of security alerts (handed to guard25 cloud) and account notes (mailed by the shop).

Settings are stored in `core_config_data` under `guard25/`.

## Tests

```bash
# Unit tests (the module installed with Composer; use app/code/Solution25/Guard25 for a copy in app/code)
vendor/bin/phpunit -c dev/tests/unit/phpunit.xml.dist vendor/solution25/module-guard25/Test/Unit

# Integration tests (Magento's integration framework; set up dev/tests/integration/etc/install-config-mysql.php and
# a phpunit configuration whose test suite points to Test/Integration of the module first)
cd dev/tests/integration && ../../../vendor/bin/phpunit -c <your configuration>

# Before a release, from a checkout of the module: the package must contain no malware signatures or cloud rules
# (--head checks the latest revision)
bin/check-package.sh
```
