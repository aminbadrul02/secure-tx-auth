<?php
namespace App\Http\Controllers;

use App\Models\{Device, Transaction, User};
use App\Services\{AuditLogger, TotpService};
use Illuminate\Http\Request;
use Illuminate\Support\Facades\{DB, Gate};

class StepUpController extends Controller
{
    private function owned(Transaction $tx): Transaction
    {
        Gate::authorize('stepUp', $tx);     // IDOR guard (TransactionPolicy): owner only, 404 otherwise
        return $tx;
    }

    public function show(Transaction $transaction)
    {
        $tx = $this->owned($transaction);
        abort_unless($tx->status === 'pending_step_up', 410);
        return view('stepup', ['tx' => $tx]);
    }

    public function verify(Request $r, Transaction $transaction, TotpService $totp, AuditLogger $audit)
    {
        $this->owned($transaction);
        $r->validate(['code' => ['required', 'digits:6']]);

        $outcome = DB::transaction(function () use ($r, $transaction, $totp, $audit) {
            $tx = Transaction::whereKey($transaction->id)->lockForUpdate()->first();
            $user = User::whereKey($tx->user_id)->lockForUpdate()->first();
            if ($tx->status !== 'pending_step_up') return 'gone';
            if (now()->greaterThan($tx->step_up_expires_at)) { $tx->update(['status' => 'expired']); $audit->record('stepup.expired', $user->id, ['tx' => $tx->id], $r->ip()); return 'expired'; }
            if ($tx->step_up_attempts >= config('risk.step_up_max_attempts')) return 'locked';

            $tx->increment('step_up_attempts');
            $step = $user->totp_secret ? $totp->verify($user->totp_secret, $r->input('code'), $user->totp_last_step) : null;
            if ($step === null) {
                if ($tx->step_up_attempts >= config('risk.step_up_max_attempts')) { $tx->update(['status' => 'step_up_failed']); }
                $audit->record('stepup.fail', $user->id, ['tx' => $tx->id, 'attempt' => $tx->step_up_attempts], $r->ip());
                return 'bad';
            }
            // Success: amount/destination are immutable on the stored row, so the approved action == the verified action.
            $user->update(['totp_last_step' => $step]);
            abort_if($tx->amount_minor > $user->balance_minor, 422, 'Insufficient balance.');
            $user->decrement('balance_minor', $tx->amount_minor);
            $tx->update(['status' => 'completed']);
            Device::firstOrCreate(['user_id' => $user->id, 'fingerprint' => $tx->device_fp],
                ['first_seen_at' => now(), 'last_seen_at' => now()]);   // device becomes "young" (7-day reduced trust)
            $audit->record('stepup.pass', $user->id, ['tx' => $tx->id], $r->ip());
            return 'ok';
        });

        return match ($outcome) {
            'ok' => redirect()->route('transfer.create')->with('status', 'Verified. Transfer completed.'),
            'bad' => back()->withErrors(['code' => 'Invalid code.']),
            default => redirect()->route('transfer.create')->withErrors(['amount' => 'Verification no longer available. Please start again.']),
        };
    }
}
