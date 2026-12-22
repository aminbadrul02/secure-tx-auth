<?php
namespace App\Http\Controllers;

use App\Models\{Device, Transaction, User};
use App\Services\{AuditLogger, GeoResolver, ProfileBuilder, RiskEngine};
use Illuminate\Http\Request;
use Illuminate\Support\Facades\{Cookie, DB};
use Illuminate\Support\Str;

class TransferController extends Controller
{
    public function create() { return view('transfer', ['balance' => auth()->user()->balance_minor / 100]); }

    public function store(Request $r, RiskEngine $engine, ProfileBuilder $profiles, GeoResolver $geo, AuditLogger $audit)
    {
        $data = $r->validate([
            'amount' => ['required', 'numeric', 'gt:0', 'max:1000000', 'regex:/^\d+(\.\d{1,2})?$/'],
            'destination' => ['required', 'string', 'regex:/^[A-Za-z0-9]{26,64}$/'],
        ]);
        $amountMinor = (int) round($data['amount'] * 100);

        // Device identity = server-issued random token in an HttpOnly cookie (not client-supplied JS fingerprint).
        $token = $r->cookie('did') ?: Str::random(48);
        $fp = hash('sha256', $token);

        $result = DB::transaction(function () use ($r, $engine, $profiles, $geo, $audit, $amountMinor, $data, $fp) {
            $user = User::whereKey(auth()->id())->lockForUpdate()->first();   // serialises concurrent transfers
            abort_if($amountMinor > $user->balance_minor, 422, 'Insufficient balance.');

            $device = Device::where(['user_id' => $user->id, 'fingerprint' => $fp])->first();
            $profile = $profiles->build($user, $user->balance_minor / 100);
            $ctx = ['amount' => $amountMinor / 100, 'country' => $geo->country($r), 'device_fp' => $fp, 'now' => time()];

            $t0 = hrtime(true);
            $risk = $engine->evaluate($profile, $ctx);
            $latencyUs = (int) ((hrtime(true) - $t0) / 1000);

            $tx = new Transaction([
                'user_id' => $user->id, 'amount_minor' => $amountMinor, 'destination' => $data['destination'],
                'country' => $ctx['country'], 'device_fp' => $fp, 'risk_score' => $risk['score'],
                'risk_factors' => $risk['factors'], 'decision' => $risk['decision'],
                'status' => match ($risk['decision']) { 'approve' => 'completed', 'step_up' => 'pending_step_up', 'block' => 'blocked' },
            ]);
            if ($risk['decision'] === 'step_up') $tx->step_up_expires_at = now()->addSeconds(config('risk.step_up_ttl_s'));
            $tx->save();

            if ($risk['decision'] === 'approve') {
                $user->decrement('balance_minor', $amountMinor);
                $device ? $device->update(['last_seen_at' => now()]) : null;
            }
            $audit->record('transfer.' . $risk['decision'], $user->id,
                ['tx' => $tx->id, 'amount_minor' => $amountMinor, 'score' => $risk['score'], 'factors' => $risk['factors'],
                 'country' => $ctx['country'], 'engine_latency_us' => $latencyUs], $r->ip());
            return [$tx, $risk];
        });
        [$tx, $risk] = $result;

        $resp = match ($risk['decision']) {
            'approve' => redirect()->route('transfer.create')->with('status', 'Transfer completed.'),
            'step_up' => redirect()->route('stepup.show', $tx),
            'block'   => redirect()->route('transfer.create')->withErrors(['amount' => 'This transfer was blocked and sent for review.']),
        };
        return $resp->withCookie(cookie('did', $token, 60 * 24 * 365, '/', null, true, true, false, 'strict'));
    }
}
