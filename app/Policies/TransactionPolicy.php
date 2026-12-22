<?php

namespace App\Policies;

use App\Models\{Transaction, User};
use Illuminate\Auth\Access\Response;

class TransactionPolicy
{
    /** Step-up challenge: owner only. Non-owners get 404 so the existence of other users' IDs is not revealed. */
    public function stepUp(User $user, Transaction $tx): Response
    {
        return $user->id === $tx->user_id ? Response::allow() : Response::denyAsNotFound();
    }

    /** Review of a blocked transaction: separation of duties (admin role is enforced by route middleware). */
    public function review(User $user, Transaction $tx): Response
    {
        return $user->id === $tx->user_id ? Response::deny('Separation of duties.') : Response::allow();
    }
}
