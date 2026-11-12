<?php

use App\Http\Controllers\PostController;
use Illuminate\Support\Facades\Route;

Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:5,1');

Route::middleware(['auth'])->group(function () {
    Route::get('/posts/{id}', [PostController::class, 'show']);
    Route::put('/posts/{id}', [PostController::class, 'update']);
    Route::prefix('admin')->middleware('can:manage-settings')->group(function () {
        Route::post('/settings', [PostController::class, 'settings']);
    });
});
