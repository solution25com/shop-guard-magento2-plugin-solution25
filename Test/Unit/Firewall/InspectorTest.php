<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Firewall;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Firewall\EarlyFirewall;
use Solution25\Guard25\Firewall\Inspector;

class InspectorTest extends TestCase
{
    private const PROBES = [
        'paths' => [
            'secret_files' => '#^/\.(env|git|svn)(/|\.|$)#i',
            'database_tools' => '#^/(phpmyadmin|pma|adminer)(/|\.php|$)#i',
        ],
        'user_agents' => '#(sqlmap|nikto|nuclei)#i',
    ];

    public function testAttacksInTheQuery(): void
    {
        $this->assertSame('sqli', Inspector::attack('q=1%20UNION%20ALL%20SELECT%202'));
        $this->assertSame('sqli', Inspector::attack('id=1%20and%20sleep(5)'));
        $this->assertSame('traversal', Inspector::attack('f=..%252F..%252F..%252Fapp%252Fetc%252Fenv.php'));
        $this->assertSame('wrapper', Inspector::attack('page=php://filter/convert.base64-encode/resource=index'));
        $this->assertSame('xss', Inspector::attack('q=%3Cscript%3Ealert(1)%3C/script%3E'));
        $this->assertSame('xss', Inspector::attack('q=x%22%20onerror=alert(1)'));
    }

    public function testNormalShopRequestsPass(): void
    {
        foreach (['', 'q=union+jack+t-shirt', 'q=select+your+size', 'p=2&product_list_order=price', 'q=../shoes', 'q=java+script+book'] as $query) {
            $this->assertNull(Inspector::attack($query), $query);
        }
    }

    public function testProbes(): void
    {
        $this->assertSame('probe_secret_files', Inspector::probe('/.env', '', self::PROBES));
        $this->assertSame('probe_secret_files', Inspector::probe('/.git/config', '', self::PROBES));
        $this->assertSame('probe_database_tools', Inspector::probe('/phpmyadmin/index.php', '', self::PROBES));
        $this->assertSame('probe_scanner', Inspector::probe('/', 'sqlmap/1.7#stable', self::PROBES));
        $this->assertNull(Inspector::probe('/women/tops.html', 'Mozilla/5.0', self::PROBES));
        $this->assertNull(Inspector::probe('/.well-known/security.txt', 'Mozilla/5.0', self::PROBES));
        $this->assertNull(Inspector::probe('/.env', '', ['paths' => [], 'user_agents' => '']));
    }

    public function testPath(): void
    {
        $this->assertSame('/customer/account/loginPost', Inspector::path('/index.php/customer/account/loginPost?x=1'));
        $this->assertSame('/', Inspector::path('/index.php'));
        $this->assertSame('/.env', Inspector::path('/%2Eenv'));
        $this->assertSame('/', Inspector::path(''));
    }

    public function testLoginPaths(): void
    {
        $this->assertSame(1, preg_match(Inspector::LOGIN_PATHS, '/rest/default/V1/integration/customer/token'));
        $this->assertSame(1, preg_match(Inspector::LOGIN_PATHS, '/customer/account/loginPost/'));
        $this->assertSame(0, preg_match(Inspector::LOGIN_PATHS, '/customer/account/create'));
    }

    /**
     * The firewall before Magento cannot load this class, so it repeats the regexes: they must stay identical.
     */
    public function testEarlyFirewallUsesTheSameRules(): void
    {
        $script = (string) file_get_contents(dirname(__DIR__, 3) . '/Firewall/early/guard25-firewall.php');
        foreach (Inspector::ATTACKS as $name => $regex) {
            $this->assertStringContainsString("'" . $name . "' => '" . str_replace('\\\\', '\\\\\\\\', $regex) . "'", $script, $name);
        }
        $this->assertStringContainsString(substr(Inspector::LOGIN_PATHS, 1, -2), $script);
    }

    public function testServerConfigBlockIsRemovedExactly(): void
    {
        $block = EarlyFirewall::BEGIN . "\nauto_prepend_file = '/x/guard25-waf.php'\n" . EarlyFirewall::END . "\n";
        foreach (["memory_limit = 756M", "memory_limit = 756M\n", ''] as $original) {
            $this->assertSame($original, EarlyFirewall::stripBlock($original . "\n" . $block, EarlyFirewall::BEGIN, EarlyFirewall::END));
            $this->assertSame($original, EarlyFirewall::stripBlock($block . $original, EarlyFirewall::BEGIN, EarlyFirewall::END));
        }
    }
}
