<?php

declare(strict_types=1);

namespace Solution25\Guard25\Test\Unit\Scan;

use PHPUnit\Framework\TestCase;
use Solution25\Guard25\Scan\FileTypes;

class FileTypesTest extends TestCase
{
    public function testCredentialsAndDataFilesAreSensitive(): void
    {
        foreach ([
            'app/etc/env.php', 'app/etc/config.php', 'auth.json', 'var/composer_home/auth.json', '.env', 'tools/.env.local',
            'certs/shop.key', 'certs/shop.pem', 'id_rsa', 'pub/media/export.csv', 'backup.sql', 'backup.sql.gz', 'db.dump',
        ] as $path) {
            $this->assertTrue(FileTypes::sensitive($path), $path);
        }
        foreach (['app/code/A/B.php', 'pub/index.php', 'app/etc/di.xml', 'pub/media/logo.jpg', 'lib/web/x.js', 'environment.php'] as $path) {
            $this->assertFalse(FileTypes::sensitive($path), $path);
        }
    }

    public function testOnlyContentThatCanCarryCodeIsSentForDataFiles(): void
    {
        $this->assertTrue(FileTypes::mayCarryCode("GIF89a\x00<?php system(\$_GET['c']);"));
        $this->assertTrue(FileTypes::mayCarryCode('<svg><SCRIPT>alert(1)</SCRIPT></svg>'));
        $this->assertFalse(FileTypes::mayCarryCode("name;email\nJane;jane@example.invalid\n"));
        $this->assertFalse(FileTypes::mayCarryCode("\x89PNG\r\n\x1a\n"));
    }
}
