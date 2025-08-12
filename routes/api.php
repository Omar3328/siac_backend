<?php
use App\Http\Controllers\AuthController;
Route::post('register', [AuthController::class, 'register']); // ruta pública
Route::post('login', [AuthController::class, 'login']); // ruta pública
Route::middleware('auth:api')->post('/logout', [AuthController::class, 'logout']);

Route::post('/password/send-code', [AuthController::class, 'enviarCodigoRecuperacion']);
Route::post('/password/reset-code', [AuthController::class, 'restablecerContrasenaConCodigo']);

Route::middleware('auth.token')->group(function () {
    Route::get('profile', [AuthController::class, 'profile']); // ruta protegida
});
