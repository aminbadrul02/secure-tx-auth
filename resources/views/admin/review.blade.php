<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Review queue</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"></head>
<body class="container py-4"><h1 class="h4">Blocked transactions</h1>
<div class="alert {{ $audit_ok ? 'alert-success' : 'alert-danger' }}">Audit chain: {{ $audit_ok ? 'intact' : 'TAMPERING DETECTED' }}</div>
<table class="table"><tr><th>ID</th><th>User</th><th>Amount</th><th>Score</th><th>Factors</th><th></th></tr>
@foreach($queue as $q)<tr><td>{{ $q->id }}</td><td>{{ $q->user->email }}</td><td>{{ number_format($q->amount_minor/100,2) }}</td><td>{{ $q->risk_score }}</td>
<td><small>@foreach($q->risk_factors as $k=>$v){{ $k }}={{ $v }} @endforeach</small></td>
<td><form method="POST" action="{{ route('admin.decide', $q) }}" class="d-flex gap-1">@csrf
<input name="note" class="form-control form-control-sm" placeholder="Reason (required)" required minlength="5">
<button name="action" value="release" class="btn btn-sm btn-success">Release</button>
<button name="action" value="reject" class="btn btn-sm btn-danger">Reject</button></form></td></tr>@endforeach</table>
{{ $queue->links() }}</body></html>
