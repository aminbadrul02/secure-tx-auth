<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;

class Device extends Model
{
    public $timestamps = false;   // table only has first_seen_at / last_seen_at

    protected $fillable = ['user_id', 'fingerprint', 'user_agent_hash', 'first_seen_at', 'last_seen_at'];
    protected $casts = ['first_seen_at' => 'datetime', 'last_seen_at' => 'datetime'];
}
