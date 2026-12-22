<?php

namespace App\Services;

use App\Models\AuditLog;
use Illuminate\Support\Facades\DB;

/** Append-only, hash-chained audit trail. Editing or deleting any row breaks every later hash (see `audit:verify`). */
class AuditLogger
{
    public function record(string $event, ?int $actorId, array $payload = [], ?string $ip = null): AuditLog
    {
        return DB::transaction(function () use ($event, $actorId, $payload, $ip) {
            $prev = AuditLog::query()->lockForUpdate()->orderByDesc('id')->first();
            $prevHash = $prev?->hash ?? str_repeat('0', 64);
            $ts = now()->format('Y-m-d H:i:s');
            $body = json_encode(['e' => $event, 'a' => $actorId, 'p' => $payload, 'ip' => $ip, 't' => $ts], JSON_UNESCAPED_SLASHES);
            return AuditLog::create([
                'event' => $event, 'actor_id' => $actorId, 'payload' => $payload, 'ip' => $ip,
                'prev_hash' => $prevHash, 'hash' => hash('sha256', $prevHash . $body), 'logged_at' => $ts,
            ]);
        });
    }

    /** @return int|null id of first tampered row, or null if the chain is intact */
    public function verify(): ?int
    {
        $prevHash = str_repeat('0', 64);
        foreach (AuditLog::query()->orderBy('id')->cursor() as $row) {
            $body = json_encode(['e' => $row->event, 'a' => $row->actor_id, 'p' => $row->payload, 'ip' => $row->ip, 't' => $row->logged_at], JSON_UNESCAPED_SLASHES);
            if ($row->prev_hash !== $prevHash || !hash_equals($row->hash, hash('sha256', $prevHash . $body))) return $row->id;
            $prevHash = $row->hash;
        }
        return null;
    }
}
