<?php
// Mirrors CONFIG in simulation/risk_engine.py. Thresholds were fixed a priori (not tuned on test data).
return [
    'weights_max' => ['amount' => 35, 'location' => 25, 'device' => 25, 'frequency' => 15],
    'thresholds' => ['medium' => 25, 'high' => 55],
    'amount_ratio_bands' => [[2.0, 0], [3.0, 8], [5.0, 18], [10.0, 28]], // above last band => 35
    'amount_floor' => 10.0,
    'cold_start_avg' => 100.0,       // used when the user has < cold_start_min_tx completed transfers
    'cold_start_min_tx' => 5,
    'drain_fraction' => 0.80,
    'drain_min_score' => 28,
    'device_young_days' => 7,
    'device_young_score' => 8,
    'country_secondary_score' => 8,
    'frequency_window_s' => 600,
    'frequency_scores' => [0 => 0, 1 => 4, 2 => 9],  // >= 3 attempts => 15
    'step_up_ttl_s' => 300,
    'step_up_max_attempts' => 3,
    // Test hook ONLY. Ignored unless app()->environment(['local','testing']).
    'allow_simulated_country_header' => env('RISK_ALLOW_SIM_COUNTRY', false),
];
