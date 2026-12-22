<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;

class Transaction extends Model
{
    // Never filled from request input directly; controllers set these explicitly.
    protected $fillable = [
        'user_id', 'amount_minor', 'destination', 'country', 'device_fp',
        'risk_score', 'risk_factors', 'decision', 'status',
        'step_up_attempts', 'step_up_expires_at',
        'reviewed_by', 'reviewed_at', 'review_note',
    ];
    protected $casts = [
        'risk_factors' => 'array',
        'step_up_expires_at' => 'datetime',
        'reviewed_at' => 'datetime',
    ];
    public function user() { return $this->belongsTo(User::class); }
}
