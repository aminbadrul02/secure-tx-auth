<?php

namespace App\Services;

use Illuminate\Http\Request;

/**
 * Resolves the request's country. Production: plug in MaxMind GeoLite2 (see README).
 * The X-Simulated-Country header exists only so the evaluation harness can drive scenarios,
 * and is ignored outside local/testing environments.
 */
class GeoResolver
{
    public function country(Request $r): string
    {
        if (config('risk.allow_simulated_country_header') && app()->environment(['local', 'testing'])
            && preg_match('/^[A-Z]{2}$/', (string) $r->header('X-Simulated-Country'))) {
            return $r->header('X-Simulated-Country');
        }
        return $r->server('GEOIP_COUNTRY_CODE', 'XX'); // 'XX' = unknown => treated as unrecognised location
    }
}
