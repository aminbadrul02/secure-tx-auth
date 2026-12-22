<?php
namespace Tests\Unit;
use App\Services\RiskEngine;
use PHPUnit\Framework\TestCase;

/** Parity tests: expected values were produced by simulation/risk_engine.py */
class RiskEngineTest extends TestCase
{
    private function cfg(): array { return require __DIR__ . '/../../config/risk.php'; }
    private function profile(array $o = []): array
    {
        return array_merge(['avg_amount' => 200.0, 'balance' => 10000.0, 'home_country' => 'MY', 'trusted_countries' => ['SG'],
            'devices' => ['dev-a' => 1_800_000_000 - 100 * 86400], 'recent_attempts' => []], $o);
    }
    private function ctx(array $o = []): array { return array_merge(['amount' => 200.0, 'country' => 'MY', 'device_fp' => 'dev-a', 'now' => 1_800_000_000], $o); }

    public function test_normal_transfer_is_approved(): void
    {
        $r = (new RiskEngine($this->cfg()))->evaluate($this->profile(), $this->ctx());
        $this->assertSame(['score' => 0, 'decision' => 'approve'], ['score' => $r['score'], 'decision' => $r['decision']]);
    }
    public function test_unknown_device_alone_requires_step_up(): void
    {
        $r = (new RiskEngine($this->cfg()))->evaluate($this->profile(), $this->ctx(['device_fp' => 'evil']));
        $this->assertSame(25, $r['score']); $this->assertSame('step_up', $r['decision']);
    }
    public function test_credential_drain_is_blocked(): void
    {
        $r = (new RiskEngine($this->cfg()))->evaluate($this->profile(), $this->ctx(['device_fp' => 'evil', 'country' => 'RU', 'amount' => 2400.0]));
        $this->assertSame(85, $r['score']); $this->assertSame('block', $r['decision']);   // 35 + 25 + 25
    }
    public function test_drain_fraction_floors_amount_score(): void
    {
        $r = (new RiskEngine($this->cfg()))->evaluate($this->profile(['balance' => 250.0]), $this->ctx(['amount' => 210.0]));
        $this->assertSame(28, $r['factors']['amount']);
    }
    public function test_burst_adds_frequency_points(): void
    {
        $r = (new RiskEngine($this->cfg()))->evaluate($this->profile(['recent_attempts' => [1_800_000_000 - 30, -60 + 1_800_000_000, 1_800_000_000 - 90]]), $this->ctx());
        $this->assertSame(15, $r['factors']['frequency']);
    }
    public function test_trusted_secondary_country_scores_low(): void
    {
        $r = (new RiskEngine($this->cfg()))->evaluate($this->profile(), $this->ctx(['country' => 'SG']));
        $this->assertSame(8, $r['factors']['location']);
    }
}
