<?php
namespace App\Http\Controllers;
use Illuminate\Support\Facades\Mail;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Illuminate\Support\Facades\Validator;

class AuthController extends Controller
{
    private $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

    private function vigenere_encrypt($plaintext, $key) {
        $plaintext = strtoupper($plaintext);
        $key = strtoupper($key);
        $output = '';
        $alphabet_length = strlen($this->alphabet);
        $key_length = strlen($key);

        for ($i = 0, $j = 0; $i < strlen($plaintext); $i++) {
            $c = $plaintext[$i];
            $pos = strpos($this->alphabet, $c);
            if ($pos === false) {
                $output .= $c;
                continue;
            }
            $key_char = $key[$j % $key_length];
            $key_pos = strpos($this->alphabet, $key_char);
            if ($key_pos === false) $key_pos = 0;

            $new_pos = ($pos + $key_pos) % $alphabet_length;
            $output .= $this->alphabet[$new_pos];
            $j++;
        }
        return $output;
    }

    private function vigenere_decrypt($ciphertext, $key) {
        $ciphertext = strtoupper($ciphertext);
        $key = strtoupper($key);
        $output = '';
        $alphabet_length = strlen($this->alphabet);
        $key_length = strlen($key);

        for ($i = 0, $j = 0; $i < strlen($ciphertext); $i++) {
            $c = $ciphertext[$i];
            $pos = strpos($this->alphabet, $c);
            if ($pos === false) {
                $output .= $c;
                continue;
            }
            $key_char = $key[$j % $key_length];
            $key_pos = strpos($this->alphabet, $key_char);
            if ($key_pos === false) $key_pos = 0;

            $new_pos = ($pos - $key_pos + $alphabet_length) % $alphabet_length;
            $output .= $this->alphabet[$new_pos];
            $j++;
        }
        return $output;
    }

    public function register(Request $r)
    {
        $v = Validator::make($r->all(), [
            'nombre' => 'required|string|max:255',
            'email' => 'required|email|unique:users,email',
            'password' => 'required|min:6|confirmed',
        ]);

        if ($v->fails()) {
            return response()->json($v->errors(), 422);
        }

        $key_for_encryption = strtoupper(preg_replace('/[^A-Z0-9]/', '', $r->email));
        $encryptedPassword = $this->vigenere_encrypt($r->password, $key_for_encryption);

        $user = User::create([
            'nombre' => $r->nombre,
            'email' => $r->email,
            'password' => $encryptedPassword,
            'rol' => 'usuario',
            'api_token' => Str::random(60),
        ]);

        return response()->json(['user' => $user], 201);
    }

    public function login(Request $r)
    {
        $v = Validator::make($r->all(), [
            'email' => 'required|email',
            'password' => 'required'
        ]);
        if ($v->fails()) return response()->json($v->errors(), 422);

        $user = User::where('email', $r->email)->first();
        if (!$user) {
            return response()->json(['message' => 'Credenciales inválidas'], 401);
        }

        $key_for_encryption = strtoupper(preg_replace('/[^A-Z0-9]/', '', $user->email));
        $decryptedPassword = $this->vigenere_decrypt($user->password, $key_for_encryption);

        if (strtoupper($r->password) !== $decryptedPassword) {
            return response()->json(['message' => 'Credenciales inválidas'], 401);
        }

        $user->api_token = Str::random(60);
        $user->save();

        return response()->json([
            'user' => $user,
            'token' => $user->api_token,
            'rol' => $user->rol,
        ]);
    }

    public function profile(Request $r)
    {
        return response()->json($r->user);
    }

    // --- Método logout para cerrar sesión ---
    public function logout(Request $request)
    {
        $user = $request->user();

        if ($user) {
            $user->api_token = null;
            $user->save();

            return response()->json(['message' => 'Sesión cerrada correctamente']);
        }

        return response()->json(['message' => 'Usuario no autenticado'], 401);
    }
   public function enviarCodigoRecuperacion(Request $request)
{
    $request->validate(['email' => 'required|email']);

    $user = User::where('email', $request->email)->first();

    if (!$user) {
        return response()->json(['message' => 'El correo no está registrado'], 404);
    }

    try {
        $codigo = rand(100000, 999999);
        $user->codigo_recuperacion = $codigo;
        $user->save();

        Mail::raw("Tu código de recuperación es: $codigo", function ($message) use ($request) {
            $message->to($request->email)
                    ->subject('Recuperación de contraseña - SIAC');
        });

        return response()->json(['message' => 'Código enviado al correo']);
    } catch (\Exception $e) {
        return response()->json([
            'message' => 'No se pudo enviar el correo',
            'error'   => $e->getMessage()
        ], 500);
    }
}

public function restablecerContrasenaConCodigo(Request $request)
{
    $request->validate([
        'email' => 'required|email',
        'codigo' => 'required|numeric',
        'password' => 'required|min:6'
    ]);

    $user = User::where('email', $request->email)
                ->where('codigo_recuperacion', $request->codigo)
                ->first();

    if (!$user) {
        return response()->json(['message' => 'Código o correo incorrecto'], 400);
    }

    // Mantener coherencia con tu método de cifrado
    $key_for_encryption = strtoupper(preg_replace('/[^A-Z0-9]/', '', $user->email));
    $encryptedPassword = $this->vigenere_encrypt($request->password, $key_for_encryption);

    $user->password = $encryptedPassword;
    $user->codigo_recuperacion = null;
    $user->save();

    return response()->json(['message' => 'Contraseña actualizada correctamente']);
}
}