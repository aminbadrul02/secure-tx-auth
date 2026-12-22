<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Verify transfer</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"></head>
<body class="container py-4"><h1 class="h4">Additional verification required</h1>
<p>Confirm sending <strong>{{ number_format($tx->amount_minor / 100, 2) }}</strong> to <code>{{ $tx->destination }}</code>.</p>
@foreach($errors->all() as $e)<div class="alert alert-danger">{{ $e }}</div>@endforeach
<form method="POST" action="{{ route('stepup.verify', $tx) }}">@csrf
 <input name="code" inputmode="numeric" pattern="\d{6}" maxlength="6" class="form-control mb-3" placeholder="6-digit authenticator code" required>
 <button class="btn btn-primary">Verify and send</button></form></body></html>
