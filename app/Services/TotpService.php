<?php

namespace App\Services;

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s). Verification returns the matched time-step so callers can block replay. */
class TotpService
{
    private const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public function newSecret(int $bytes = 20): string
    {
        $raw = random_bytes($bytes);
        $bits = '';
        foreach (str_split($raw) as $ch) $bits .= str_pad(decbin(ord($ch)), 8, '0', STR_PAD_LEFT);
        $out = '';
        foreach (str_split($bits, 5) as $chunk) $out .= self::ALPHABET[bindec(str_pad($chunk, 5, '0'))];
        return $out;
    }

    private function decode(string $b32): string
    {
        $bits = '';
        foreach (str_split(strtoupper($b32)) as $ch) {
            $v = strpos(self::ALPHABET, $ch);
            if ($v === false) continue;
            $bits .= str_pad(decbin($v), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($bits, 8) as $byte) if (strlen($byte) === 8) $out .= chr(bindec($byte));
        return $out;
    }

    public function code(string $secret, int $step): string
    {
        $hash = hash_hmac('sha1', pack('J', $step), $this->decode($secret), true);
        $o = ord($hash[19]) & 0xf;
        $bin = ((ord($hash[$o]) & 0x7f) << 24) | (ord($hash[$o + 1]) << 16) | (ord($hash[$o + 2]) << 8) | ord($hash[$o + 3]);
        return str_pad((string) ($bin % 1000000), 6, '0', STR_PAD_LEFT);
    }

    /** @return int|null matched time-step, or null if invalid. Accepts +/-1 step of drift. */
    public function verify(string $secret, string $code, ?int $lastUsedStep = null, ?int $now = null): ?int
    {
        $current = intdiv($now ?? time(), 30);
        foreach ([0, -1, 1] as $drift) {
            $step = $current + $drift;
            if ($lastUsedStep !== null && $step <= $lastUsedStep) continue;   // replay protection
            if (hash_equals($this->code($secret, $step), $code)) return $step;
        }
        return null;
    }
}
