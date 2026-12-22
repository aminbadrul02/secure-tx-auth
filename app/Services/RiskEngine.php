<?php

namespace App\Services;

/**
 * Deterministic, rule-based transaction risk scorer.
 * Pure function of ($profile, $ctx) so it is trivially unit-testable and auditable.
 *
 * $profile = [avg_amount, balance, home_country, trusted_countries[], devices[fp => first_seen_ts], recent_attempts[ts]]
 * $ctx     = [amount, country, device_fp, now]
 */
class RiskEngine
{
    public function __construct(private ?array $cfg = null)
    {
        $this->cfg = $cfg ?? config('risk');
    }

    public function evaluate(array $profile, array $ctx, array $disabled = []): array
    {
        $parts = [
            'amount'    => in_array('amount', $disabled) ? 0 : $this->amount($profile, $ctx),
            'location'  => in_array('location', $disabled) ? 0 : $this->location($profile, $ctx),
            'device'    => in_array('device', $disabled) ? 0 : $this->device($profile, $ctx),
            'frequency' => in_array('frequency', $disabled) ? 0 : $this->frequency($profile, $ctx),
        ];
        $total = array_sum($parts);
        $t = $this->cfg['thresholds'];
        $decision = $total >= $t['high'] ? 'block' : ($total >= $t['medium'] ? 'step_up' : 'approve');

        return ['score' => $total, 'decision' => $decision, 'factors' => $parts];
    }

    private function amount(array $p, array $c): int
    {
        $ratio = $c['amount'] / max($p['avg_amount'], $this->cfg['amount_floor']);
        $s = 35;
        foreach ($this->cfg['amount_ratio_bands'] as [$upper, $pts]) {
            if ($ratio <= $upper) { $s = $pts; break; }
        }
        if ($p['balance'] > 0 && $c['amount'] / $p['balance'] >= $this->cfg['drain_fraction']) {
            $s = max($s, $this->cfg['drain_min_score']);
        }
        return $s;
    }

    private function location(array $p, array $c): int
    {
        if ($c['country'] === $p['home_country']) return 0;
        if (in_array($c['country'], $p['trusted_countries'], true)) return $this->cfg['country_secondary_score'];
        return 25;
    }

    private function device(array $p, array $c): int
    {
        $firstSeen = $p['devices'][$c['device_fp']] ?? null;
        if ($firstSeen === null) return 25;
        $ageDays = ($c['now'] - $firstSeen) / 86400;
        return $ageDays < $this->cfg['device_young_days'] ? $this->cfg['device_young_score'] : 0;
    }

    private function frequency(array $p, array $c): int
    {
        $n = 0;
        foreach ($p['recent_attempts'] as $t) {
            if ($c['now'] - $t <= $this->cfg['frequency_window_s']) $n++;
        }
        return $this->cfg['frequency_scores'][$n] ?? 15;
    }
}
