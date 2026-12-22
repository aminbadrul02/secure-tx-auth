<?php
namespace Tests\Feature;

use App\Models\{Device, Transaction, User};
use App\Services\TotpService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** Assignment 8 re-test suite: file/source exposure, path manipulation, server-side logic (F01-F09). */
class FileSecurityTest extends TestCase
{
    use RefreshDatabase;

    private function user(array $o = []): User
    {
        $u = User::factory()->create();
        $u->forceFill(array_merge(['balance_minor' => 1_000_000, 'home_country' => 'MY', 'mfa_enabled' => true,
            'totp_secret' => (new TotpService)->newSecret()], $o))->save();
        Device::create(['user_id' => $u->id, 'fingerprint' => hash('sha256', 'known'), 'first_seen_at' => now()->subDays(60), 'last_seen_at' => now()]);
        return $u;
    }

    /** Recursively collect PHP/Blade/JS source files under the given project-relative folders. */
    private function sourceFiles(array $dirs): array
    {
        $files = [];
        foreach ($dirs as $d) {
            $path = base_path($d);
            if (!is_dir($path)) continue;
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS));
            foreach ($it as $f) {
                if ($f->isFile() && preg_match('/\.(php|js|sql)$/i', $f->getFilename())) $files[] = $f->getPathname();
            }
        }
        return $files;
    }

    public function test_F01_source_config_and_backup_paths_are_not_served(): void
    {
        $paths = ['/.env', '/.env.example', '/.git/config', '/composer.json', '/composer.lock', '/artisan', '/phpunit.xml',
            '/vendor/autoload.php', '/app/Models/User.php', '/config/database.php', '/storage/logs/laravel.log',
            '/resources/views/transfer.blade.php', '/database/hardening/mysql_least_privilege.sql',
            '/app.zip', '/backup.zip', '/backup.sql', '/index.php.bak', '/index.php~', '/routes/web.php.bak'];
        foreach ($paths as $p) {
            $r = $this->get($p);
            $this->assertContains($r->getStatusCode(), [403, 404], "$p returned " . $r->getStatusCode());
            $this->assertStringNotContainsString('DB_PASSWORD', (string) $r->getContent());
            $this->assertStringNotContainsString('APP_KEY', (string) $r->getContent());
        }
    }

    public function test_F02_public_directory_contains_no_backup_or_secret_files(): void
    {
        $bad = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(public_path(), \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            $n = strtolower($f->getFilename());
            if ($n === '.env' || preg_match('/(\.(bak|old|orig|save|swp|sql|zip|tar|gz|7z|rar|dump|log|env)|~)$/', $n)) $bad[] = $f->getPathname();
        }
        $this->assertSame([], $bad, 'Backup/secret-like files found under public/');
    }

    public function test_F03_apache_directory_listing_is_disabled(): void
    {
        $ht = public_path('.htaccess');
        if (!is_file($ht)) $this->markTestSkipped('No public/.htaccess (Nginx or artisan serve): verify autoindex off in the server config.');
        $this->assertStringContainsString('-Indexes', file_get_contents($ht));
    }

    public function test_F04_gitignore_excludes_env_and_backup_files(): void
    {
        $gi = file_get_contents(base_path('.gitignore'));
        $this->assertMatchesRegularExpression('/^\.env$/m', $gi);
        foreach (['*.bak', '*.zip', '*.swp'] as $pattern) {
            $this->assertStringContainsString($pattern, $gi, "$pattern missing from .gitignore");
        }
    }

    public function test_F05_no_hardcoded_credentials_in_application_code(): void
    {
        $hits = [];
        foreach ($this->sourceFiles(['app', 'config', 'routes', 'bootstrap', 'database', 'resources']) as $file) {
            foreach (file($file) as $i => $line) {
                if (preg_match('/(password|passwd|secret|api[_-]?key|token)\s*=\s*["\'][^"\']{4,}["\']/i', $line)
                    || preg_match('/base64:[A-Za-z0-9+\/=]{20,}/', $line)
                    || preg_match('/IDENTIFIED BY\s+\'(?!CHANGE_ME|__)[^\']+\'/i', $line)) {
                    $hits[] = str_replace(base_path() . DIRECTORY_SEPARATOR, '', $file) . ':' . ($i + 1);
                }
            }
        }
        $this->assertSame([], $hits, 'Possible hardcoded secrets at: ' . implode(', ', $hits));
    }

    public function test_F06_rendered_pages_do_not_leak_secrets_or_html_comments(): void
    {
        $secrets = array_filter([config('app.key'), config('database.connections.mysql.password')]);
        foreach (['/login', '/register'] as $p) {
            $body = (string) $this->get($p)->getContent();
            foreach ($secrets as $s) $this->assertStringNotContainsString($s, $body);
        }
        $u = $this->user();
        $this->actingAs($u)->withCookie('did', 'attacker')->post('/transfer', ['amount' => '50.00', 'destination' => str_repeat('a', 34)]);
        $tx = Transaction::first();
        foreach (['/transfer', route('stepup.show', $tx, false)] as $p) {
            $body = (string) $this->actingAs($u)->get($p)->getContent();
            $this->assertStringNotContainsString('<!--', $body, "HTML comment in rendered $p");
            foreach ($secrets as $s) $this->assertStringNotContainsString($s, $body);
        }
    }

    public function test_F07_directory_traversal_payloads_are_rejected(): void
    {
        $u = $this->user();
        foreach (['../../etc/passwd', '..%2f..%2fetc%2fpasswd', '%2e%2e%2f%2e%2e%2fetc%2fpasswd', '....//....//etc/passwd', '/etc/passwd', 'C:\\Windows\\win.ini'] as $payload) {
            $this->actingAs($u)->post('/transfer', ['amount' => '1', 'destination' => $payload])->assertSessionHasErrors('destination');
        }
        foreach (['..%2f..%2f.env', '%2e%2e%2f.env', '..%5c..%5c.env'] as $seg) {
            $this->actingAs($u)->get("/transfer/{$seg}/verify")->assertNotFound();
        }
    }

    public function test_F08_client_supplied_fields_cannot_override_server_side_decisions(): void
    {
        config(['risk.allow_simulated_country_header' => true]);
        $u = $this->user();
        $other = $this->user();
        $this->actingAs($u)->withCookie('did', 'attacker')->withHeader('X-Simulated-Country', 'RU')
            ->post('/transfer', [
                'amount' => '9000.00', 'destination' => str_repeat('a', 34),
                // tampered extras the server must ignore:
                'risk_score' => 0, 'decision' => 'approve', 'status' => 'completed', 'user_id' => $other->id,
                'country' => 'MY', 'device_fp' => hash('sha256', 'known'), 'balance_minor' => 99999999,
            ]);
        $tx = Transaction::first();
        $this->assertSame('blocked', $tx->status);
        $this->assertSame($u->id, $tx->user_id);
        $this->assertGreaterThanOrEqual(55, $tx->risk_score);
        $this->assertSame('RU', $tx->country);
        $this->assertSame(1_000_000, $u->fresh()->balance_minor);
        $this->assertSame(1_000_000, $other->fresh()->balance_minor);
    }

    public function test_F09_application_views_contain_no_client_side_business_logic(): void
    {
        foreach (['transfer', 'stepup', 'admin/review'] as $v) {
            $src = file_get_contents(resource_path("views/{$v}.blade.php"));
            $this->assertStringNotContainsString('<script', $src, "$v contains a script block");
            $this->assertDoesNotMatchRegularExpression('/\son(click|submit|change)\s*=/i', $src, "$v contains inline JS handlers");
        }
    }
}
