<?php

use App\Http\Controllers\PostController;
use Illuminate\Support\Facades\Route;

Route::post('/login', [AuthController::class, 'login']);

Route::middleware(['auth'])->group(function () {
    Route::get('/posts/{id}', [PostController::class, 'show']);
    Route::prefix('admin')->group(function () {
        Route::post('/settings', [PostController::class, 'settings']);
    });
});

Route::put('/posts/{id}', [PostController::class, 'update']);
