<?php
namespace App\Http\Middleware;
use Closure;
use Illuminate\Http\Request;

/** RBAC gate. Admins must also have MFA enrolled (privileged-account hardening). */
class EnsureRole
{
    public function handle(Request $request, Closure $next, string $role)
    {
        $u = $request->user();
        abort_unless($u && $u->role === $role, 403);
        abort_if($role === 'admin' && !$u->mfa_enabled, 403, 'Admin accounts require MFA enrolment.');
        return $next($request);
    }
}
