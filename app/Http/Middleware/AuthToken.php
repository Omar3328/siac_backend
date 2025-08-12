<?php
namespace App\Http\Middleware;

use Closure;
use App\Models\User;

class AuthToken
{
    public function handle($request, Closure $next)
    {
        $header = $request->header('Authorization');
        if (!$header || !preg_match('/Bearer\s+(.+)/', $header, $m)) {
            return response()->json(['message' => 'No autorizado'], 401);
        }
        $token = $m[1];
        $user = User::where('api_token', $token)->first();
        if (!$user) return response()->json(['message' => 'Token inválido'], 401);

        $request->merge(['user' => $user]);
        $request->user = $user;

        return $next($request);
    }
}
