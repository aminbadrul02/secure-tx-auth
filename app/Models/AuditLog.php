<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;

class AuditLog extends Model
{
    public $timestamps = false;
    protected $guarded = [];
    protected $casts = ['payload' => 'array'];

    // Append-only at the application layer (also revoke UPDATE/DELETE on this table for the DB user in production).
    public function save(array $options = []) { if ($this->exists) throw new \LogicException('audit_logs is append-only'); return parent::save($options); }
    public function delete() { throw new \LogicException('audit_logs is append-only'); }
}
