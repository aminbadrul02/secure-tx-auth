<?php
namespace Tests\Feature;

use App\Models\{Device, Transaction, User};
use App\Services\TotpService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\{Route, Schema};
use Tests\TestCase;

/** Assignment 7 re-test suite: SQL injection, error handling and IDOR (H01-H09). */
class DatabaseHardeningTest extends TestCase
{
    use RefreshDatabase;

    private const SQLI = ["' OR '1'='1' --", "'; DROP TABLE users; --", "\" OR \"\"=\"", "1 UNION SELECT password FROM users --"];

    private function user(array $o = []): User
    {
        $u = User::factory()->create();
        $u->forceFill(array_merge(['balance_minor' => 1_000_000, 'home_country' => 'MY', 'mfa_enabled' => true,
            'totp_secret' => (new TotpService)->newSecret()], $o))->save();
        Device::create(['user_id' => $u->id, 'fingerprint' => hash('sha256', 'known'), 'first_seen_at' => now()->subDays(60), 'last_seen_at' => now()]);
        return $u;
    }

    private function send(User $u, string $amount, string $country = 'MY', string $did = 'known')
    {
        config(['risk.allow_simulated_country_header' => true]);
        return $this->actingAs($u)->withCookie('did', $did)->withHeader('X-Simulated-Country', $country)
            ->post('/transfer', ['amount' => $amount, 'destination' => str_repeat('a', 34)]);
    }

    public function test_H01_login_sql_injection_does_not_authenticate_or_error(): void
    {
        $this->user(['email' => 'victim@example.com']);
        foreach (self::SQLI as $payload) {
            $r = $this->post('/login', ['email' => $payload, 'password' => $payload]);
            $this->assertGuest();
            $this->assertNotSame(500, $r->getStatusCode());
        }
        $this->assertTrue(Schema::hasTable('users'));
    }

    public function test_H02_single_quote_in_registration_is_stored_as_data(): void
    {
        $name = "Robert'); DROP TABLE users;--";
        $this->post('/register', ['name' => $name, 'email' => 'bobby@example.com', 'password' => 'password-123', 'password_confirmation' => 'password-123']);
        $this->assertTrue(Schema::hasTable('users'));
        $this->assertDatabaseHas('users', ['email' => 'bobby@example.com', 'name' => $name]);   // stored literally, not executed
    }

    public function test_H03_transfer_fields_reject_injection_payloads(): void
    {
        $u = $this->user();
        foreach (self::SQLI as $payload) {
            $this->actingAs($u)->post('/transfer', ['amount' => $payload, 'destination' => $payload])->assertSessionHasErrors(['amount', 'destination']);
        }
        $this->assertSame(1_000_000, $u->fresh()->balance_minor);
    }

    public function test_H04_step_up_code_field_rejects_injection_payloads(): void
    {
        $u = $this->user();
        $this->send($u, '50.00', 'MY', 'attacker');
        $tx = Transaction::first();
        foreach (self::SQLI as $payload) {
            $this->actingAs($u)->post(route('stepup.verify', $tx), ['code' => $payload])->assertSessionHasErrors('code');
        }
        $this->assertSame('pending_step_up', $tx->fresh()->status);
    }

    public function test_H05_admin_review_note_is_stored_as_data(): void
    {
        $victim = $this->user();
        $admin = $this->user(['role' => 'admin']);
        $this->send($victim, '9000.00', 'RU', 'attacker');
        $tx = Transaction::first();
        $note = "x'); DROP TABLE transactions;--";
        $this->actingAs($admin)->post(route('admin.decide', $tx), ['action' => 'reject', 'note' => $note])->assertRedirect();
        $this->assertTrue(Schema::hasTable('transactions'));
        $this->assertDatabaseHas('transactions', ['id' => $tx->id, 'status' => 'rejected', 'review_note' => $note]);
    }

    public function test_H06_non_numeric_ids_never_reach_the_database(): void
    {
        $u = $this->user();
        foreach (['abc', "1'%20OR%20'1'='1", '1%20UNION%20SELECT%201', '-1', '1.5'] as $bad) {
            $this->actingAs($u)->get("/transfer/{$bad}/verify")->assertNotFound();
        }
    }

    public function test_H07_idor_user_b_cannot_view_or_complete_user_a_transaction(): void
    {
        $a = $this->user();
        $b = $this->user();
        $this->send($a, '50.00', 'MY', 'attacker');
        $tx = Transaction::first();
        $this->actingAs($b)->get(route('stepup.show', $tx))->assertNotFound();
        $this->actingAs($b)->post(route('stepup.verify', $tx), ['code' => '123456'])->assertNotFound();
        $this->assertSame('pending_step_up', $tx->fresh()->status);
        $this->assertSame(1_000_000, $a->fresh()->balance_minor);
        $this->assertSame(1_000_000, $b->fresh()->balance_minor);
    }

    public function test_H08_nonexistent_id_and_foreign_id_look_identical(): void
    {
        $a = $this->user();
        $b = $this->user();
        $this->send($a, '50.00', 'MY', 'attacker');
        $tx = Transaction::first();
        $foreign = $this->actingAs($b)->get(route('stepup.show', $tx));
        $missing = $this->actingAs($b)->get('/transfer/999999/verify');
        $this->assertSame($missing->getStatusCode(), $foreign->getStatusCode());   // no ID-enumeration oracle
    }

    public function test_H09_internal_errors_show_a_generic_page_only(): void
    {
        config(['app.debug' => false]);
        Route::get('/_boom', fn () => throw new \RuntimeException('SQLSTATE[42S02]: Base table users secret_column'));
        $r = $this->get('/_boom');
        $r->assertStatus(500);
        $r->assertSee('an error has occurred');
        foreach (['SQLSTATE', 'secret_column', 'RuntimeException', 'Stack trace'] as $leak) {
            $r->assertDontSee($leak);
        }
    }
}
