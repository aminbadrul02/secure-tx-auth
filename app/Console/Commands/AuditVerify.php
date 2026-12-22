<?php
namespace App\Console\Commands;
use App\Services\AuditLogger;
use Illuminate\Console\Command;

class AuditVerify extends Command
{
    protected $signature = 'audit:verify';
    protected $description = 'Verify the hash chain of audit_logs';
    public function handle(AuditLogger $a): int
    {
        $bad = $a->verify();
        $bad === null ? $this->info('Audit chain intact.') : $this->error("Tampering detected at audit_logs.id = $bad");
        return $bad === null ? self::SUCCESS : self::FAILURE;
    }
}
