<?php
namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Models\{Transaction, User};
use App\Services\AuditLogger;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\{DB, Gate};

class ReviewController extends Controller
{
    public function index()
    {
        return view('admin.review', [
            'queue' => Transaction::with('user:id,email')->where('status', 'blocked')->latest()->paginate(25),
            'audit_ok' => app(AuditLogger::class)->verify() === null,
        ]);
    }

    public function decide(Request $r, Transaction $transaction, AuditLogger $audit)
    {
        $d = $r->validate(['action' => ['required', 'in:release,reject'], 'note' => ['required', 'string', 'min:5', 'max:255']]);
        DB::transaction(function () use ($r, $transaction, $d, $audit) {
            $tx = Transaction::whereKey($transaction->id)->lockForUpdate()->first();
            abort_unless($tx->status === 'blocked', 409);
            Gate::authorize('review', $tx);      // TransactionPolicy: not your own transaction (separation of duties)
            if ($d['action'] === 'release') {
                $u = User::whereKey($tx->user_id)->lockForUpdate()->first();
                abort_if($tx->amount_minor > $u->balance_minor, 422, 'Insufficient balance.');
                $u->decrement('balance_minor', $tx->amount_minor);
            }
            $tx->update(['status' => $d['action'] === 'release' ? 'completed' : 'rejected',
                         'reviewed_by' => auth()->id(), 'reviewed_at' => now(), 'review_note' => $d['note']]);
            $audit->record('review.' . $d['action'], auth()->id(), ['tx' => $tx->id, 'note' => $d['note']], $r->ip());
        });
        return back();
    }
}
