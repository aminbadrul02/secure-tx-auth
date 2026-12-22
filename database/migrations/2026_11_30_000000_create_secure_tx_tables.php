<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::table('users', function (Blueprint $t) {
            $t->string('role', 16)->default('user');                 // user | admin
            $t->string('home_country', 2)->default('MY');
            $t->json('trusted_countries')->nullable();
            $t->text('totp_secret')->nullable();                     // encrypted cast
            $t->boolean('mfa_enabled')->default(false);
            $t->unsignedBigInteger('totp_last_step')->nullable();    // replay protection
            $t->unsignedBigInteger('balance_minor')->default(0);
        });
        Schema::create('devices', function (Blueprint $t) {
            $t->id();
            $t->foreignId('user_id')->constrained()->cascadeOnDelete();
            $t->char('fingerprint', 64);                             // sha256(server-issued random device token)
            $t->char('user_agent_hash', 64)->nullable();
            $t->timestamp('first_seen_at'); $t->timestamp('last_seen_at');
            $t->unique(['user_id', 'fingerprint']);
        });
        Schema::create('transactions', function (Blueprint $t) {
            $t->id();
            $t->foreignId('user_id')->constrained();
            $t->unsignedBigInteger('amount_minor');
            $t->string('destination', 128);
            $t->string('country', 2); $t->char('device_fp', 64);
            $t->unsignedTinyInteger('risk_score'); $t->json('risk_factors');
            $t->string('decision', 8);                               // approve | step_up | block
            $t->string('status', 24)->index();                       // completed | pending_step_up | blocked | rejected | step_up_failed | expired
            $t->unsignedTinyInteger('step_up_attempts')->default(0);
            $t->timestamp('step_up_expires_at')->nullable();
            $t->foreignId('reviewed_by')->nullable()->constrained('users');
            $t->timestamp('reviewed_at')->nullable(); $t->string('review_note', 255)->nullable();
            $t->timestamps();
            $t->index(['user_id', 'created_at']);
        });
        Schema::create('audit_logs', function (Blueprint $t) {
            $t->id();
            $t->string('event', 64)->index(); $t->unsignedBigInteger('actor_id')->nullable();
            $t->json('payload'); $t->string('ip', 45)->nullable();
            $t->char('prev_hash', 64); $t->char('hash', 64);
            $t->timestamp('logged_at');
        });
    }
    public function down(): void
    {
        Schema::dropIfExists('audit_logs'); Schema::dropIfExists('transactions'); Schema::dropIfExists('devices');
        Schema::table('users', fn (Blueprint $t) => $t->dropColumn(['role', 'home_country', 'trusted_countries', 'totp_secret', 'mfa_enabled', 'totp_last_step', 'balance_minor']));
    }
};
