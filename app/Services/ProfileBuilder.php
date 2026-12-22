<?php

namespace App\Services;

use App\Models\Device;
use App\Models\Transaction;
use App\Models\User;

/** Builds the behavioural profile consumed by RiskEngine from the database. */
class ProfileBuilder
{
    public function build(User $user, float $balance): array
    {
        $cfg = config('risk');
        $completed = Transaction::where('user_id', $user->id)->where('status', 'completed')
            ->latest('id')->limit(30)->pluck('amount_minor');
        $avg = $completed->count() >= $cfg['cold_start_min_tx'] ? ($completed->avg() / 100) : $cfg['cold_start_avg'];

        return [
            'avg_amount' => (float) $avg,
            'balance' => $balance,
            'home_country' => $user->home_country,
            'trusted_countries' => $user->trusted_countries ?? [],
            'devices' => Device::where('user_id', $user->id)->get()
                ->mapWithKeys(fn ($d) => [$d->fingerprint => $d->first_seen_at->timestamp])->all(),
            // all ATTEMPTS count (including blocked / abandoned) so retry-bursts are visible
            'recent_attempts' => Transaction::where('user_id', $user->id)
                ->where('created_at', '>=', now()->subSeconds($cfg['frequency_window_s']))
                ->pluck('created_at')->map->timestamp->all(),
        ];
    }
}
