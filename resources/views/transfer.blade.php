<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Transfer</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"></head>
<body class="container py-4"><h1 class="h4">Send funds</h1><p>Balance: {{ number_format($balance, 2) }}</p>
@if(session('status'))<div class="alert alert-success">{{ session('status') }}</div>@endif
@foreach($errors->all() as $e)<div class="alert alert-danger">{{ $e }}</div>@endforeach
<form method="POST" action="{{ route('transfer.store') }}">@csrf
 <div class="mb-3"><label class="form-label">Destination address</label><input name="destination" class="form-control" value="{{ old('destination') }}" required></div>
 <div class="mb-3"><label class="form-label">Amount</label><input name="amount" class="form-control" value="{{ old('amount') }}" required></div>
 <button class="btn btn-primary">Send</button></form></body></html>
