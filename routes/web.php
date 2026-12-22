<?php

use App\Http\Controllers\Admin\ReviewController;
use App\Http\Controllers\ProfileController;
use App\Http\Controllers\StepUpController;
use App\Http\Controllers\TransferController;
use Illuminate\Support\Facades\Route;

// Route-level type constraint: non-numeric IDs never reach the controller or the database (404).
Route::pattern('transaction', '[0-9]+');

// ---- Breeze defaults (kept) ----
Route::get('/', function () {
    return view('welcome');
});

Route::get('/dashboard', function () {
    return view('dashboard');
})->middleware(['auth', 'verified'])->name('dashboard');

Route::middleware('auth')->group(function () {
    Route::get('/profile', [ProfileController::class, 'edit'])->name('profile.edit');
    Route::patch('/profile', [ProfileController::class, 'update'])->name('profile.update');
    Route::delete('/profile', [ProfileController::class, 'destroy'])->name('profile.destroy');
});

// ---- Secure transaction authorization prototype ----
Route::middleware(['auth', 'throttle:20,1'])->group(function () {
    Route::get('/transfer', [TransferController::class, 'create'])->name('transfer.create');
    Route::post('/transfer', [TransferController::class, 'store'])->name('transfer.store');
    Route::get('/transfer/{transaction}/verify', [StepUpController::class, 'show'])->name('stepup.show');
    Route::post('/transfer/{transaction}/verify', [StepUpController::class, 'verify'])->name('stepup.verify');
});

Route::middleware(['auth', 'role:admin'])->prefix('admin')->group(function () {
    Route::get('/review', [ReviewController::class, 'index'])->name('admin.review');
    Route::post('/review/{transaction}', [ReviewController::class, 'decide'])->name('admin.decide');
});

require __DIR__ . '/auth.php';
