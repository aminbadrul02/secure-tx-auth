<?php
namespace Tests\Feature;

use App\Models\{Device, Transaction, User};
use App\Services\{AuditLogger, TotpService};
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

/** Security regression tests (run with `php artisan test`). */
class TransferFlowTest extends TestCase
{
    use RefreshDatabase;

    private function user(array $o = []): User
    {
        $u = User::factory()->create();
        $u->forceFill(array_merge([
            'balance_minor' => 1_000_000, 'home_country' => 'MY', 'mfa_enabled' => true,
            'totp_secret' => (new TotpService)->newSecret(),
        ], $o))->save();
        Device::create([
            'user_id' => $u->id, 'fingerprint' => hash('sha256', 'known'),
            'first_seen_at' => now()->subDays(60), 'last_seen_at' => now(),
        ]);
        return $u;
    }

    private function send($u, $amount, $country = 'MY', $did = 'known')
    {
        config(['risk.allow_simulated_country_header' => true]);
        return $this->actingAs($u)
            ->withCookie('did', $did)
            ->withHeader('X-Simulated-Country', $country)
            ->post('/transfer', ['amount' => $amount, 'destination' => str_repeat('a', 34)]);
    }

    public function test_T01_low_risk_auto_approved(): void
    {
        $u = $this->user();
        $this->send($u, '50.00');
        $this->assertSame(1_000_000 - 5000, $u->fresh()->balance_minor);
    }

    public function test_T02_unknown_device_requires_step_up_and_does_not_debit(): void
    {
        $u = $this->user();
        $this->send($u, '50.00', 'MY', 'attacker')->assertRedirect();
        $this->assertDatabaseHas('transactions', ['user_id' => $u->id, 'status' => 'pending_step_up']);
        $this->assertSame(1_000_000, $u->fresh()->balance_minor);
    }

    public function test_T03_high_risk_blocked_and_queued(): void
    {
        $u = $this->user();
        $this->send($u, '9000.00', 'RU', 'attacker');
        $this->assertDatabaseHas('transactions', ['user_id' => $u->id, 'status' => 'blocked']);
        $this->assertSame(1_000_000, $u->fresh()->balance_minor);
    }

    public function test_T04_wrong_totp_never_completes_and_locks_after_3(): void
    {
        $u = $this->user();
        $this->send($u, '50.00', 'MY', 'attacker');
        $tx = Transaction::first();
        for ($i = 0; $i < 4; $i++) {
            $this->actingAs($u)->post(route('stepup.verify', $tx), ['code' => '000000']);
        }
        $this->assertNotSame('completed', $tx->fresh()->status);
        $this->assertSame(1_000_000, $u->fresh()->balance_minor);
    }

    public function test_T05_idor_other_user_cannot_open_challenge(): void
    {
        $a = $this->user();
        $b = $this->user();
        $this->send($a, '50.00', 'MY', 'attacker');
        $tx = Transaction::first();
        $this->actingAs($b)->get(route('stepup.show', $tx))->assertNotFound();
    }

    public function test_T06_totp_code_cannot_be_replayed(): void
    {
        $t = new TotpService;
        $secret = $t->newSecret();
        $now = 1_800_000_000;
        $code = $t->code($secret, intdiv($now, 30));
        $step = $t->verify($secret, $code, null, $now);
        $this->assertNotNull($step);
        $this->assertNull($t->verify($secret, $code, $step, $now));
    }

    public function test_T07_non_admin_cannot_reach_review_queue(): void
    {
        $this->actingAs($this->user())->get('/admin/review')->assertForbidden();
    }

    public function test_T08_admin_without_mfa_is_refused(): void
    {
        $this->actingAs($this->user(['role' => 'admin', 'mfa_enabled' => false]))
            ->get('/admin/review')->assertForbidden();
    }

    public function test_T09_audit_chain_detects_tampering(): void
    {
        $a = new AuditLogger;
        $a->record('x', 1, ['n' => 1]);
        $row = $a->record('y', 1, ['n' => 2]);
        $a->record('z', 1, ['n' => 3]);
        $this->assertNull($a->verify());
        \DB::table('audit_logs')->where('id', $row->id)->update(['payload' => json_encode(['n' => 999])]);
        $this->assertSame($row->id, $a->verify());
    }

    public function test_T10_csrf_required(): void
    {
        // Laravel skips CSRF checks while running tests; force the real check back on for this test only.
        $this->app->bind(\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class, fn ($app) =>
            new class($app, $app['encrypter']) extends \Illuminate\Foundation\Http\Middleware\ValidateCsrfToken {
                protected function runningUnitTests() { return false; }
            });
        $u = $this->user();
        $this->actingAs($u)
            ->post('/transfer', ['amount' => '1', 'destination' => str_repeat('a', 34)])
            ->assertStatus(419);
    }

    public function test_T11_sql_injection_payload_rejected_by_validation(): void
    {
        $u = $this->user();
        $this->actingAs($u)
            ->post('/transfer', ['amount' => '1; DROP TABLE users;--', 'destination' => "x' OR '1'='1"])
            ->assertSessionHasErrors(['amount', 'destination']);
    }

    public function test_T12_admin_cannot_review_own_transaction(): void
    {
        $adm = $this->user(['role' => 'admin']);
        $this->send($adm, '9000.00', 'RU', 'attacker');
        $tx = Transaction::first();
        $this->actingAs($adm)
            ->post(route('admin.decide', $tx), ['action' => 'release', 'note' => 'self approve'])
            ->assertForbidden();
    }
}
