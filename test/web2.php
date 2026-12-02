<?php
/**
 * Tests du flux web2 contre le faux serveur test/mock-server.php.
 *   php test/web2.php            (lance le faux serveur lui-même sur un port libre)
 * Sortie : une ligne OK/KO par vérification, code retour 1 si un test échoue.
 */
spl_autoload_register(function ($class) {
    $prefix = 'Certhis\\Sdk\\';
    if (strpos($class, $prefix) === 0) {
        $f = __DIR__ . '/../src/' . substr($class, strlen($prefix)) . '.php';
        if (file_exists($f)) require $f;
    }
});

use Certhis\Sdk\Certhis;
use Certhis\Sdk\CerthisException;
use Certhis\Sdk\Sign;

@unlink(sys_get_temp_dir() . '/certhis-sdk-mock-state.json');
$port = 18000 + random_int(0, 999);
$cmd = escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr -d pcre.jit=0 -S 127.0.0.1:' . $port . ' ' . escapeshellarg(__DIR__ . '/mock-server.php');
$proc = proc_open($cmd, [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
register_shutdown_function(function () use ($proc) { proc_terminate($proc); });
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) usleep(100000);
$api = 'http://127.0.0.1:' . $port;

$fails = 0;
function check($label, $cond)
{
    global $fails;
    echo ($cond ? 'OK ' : 'KO ') . $label . "\n";
    if (!$cond) $fails++;
}
function raw($api, $path, $body)
{
    $ch = curl_init($api . $path);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => json_encode($body), CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => ['Content-Type: application/json']]);
    curl_exec($ch);
    curl_close($ch);
}

$logs = [];
$saved = [];
$certhis = new Certhis($api, null, [
    'logger' => function ($level, $msg, $ctx) use (&$logs) { $logs[] = $level . ' ' . $msg . ' ' . json_encode($ctx); },
    'log_level' => 'debug',
    'on_tokens' => function ($t) use (&$saved) { $saved[] = $t; }
]);

// 1. OTP
$r = $certhis->auth()->otpStart('test@example.com');
check('otpStart → sent', !empty($r['sent']));
try {
    $certhis->auth()->otpVerify('test@example.com', '000000');
    check('mauvais code → exception', false);
} catch (CerthisException $e) {
    check('mauvais code → CerthisException invalid_code / 400', $e->getErrorCode() === 'invalid_code' && $e->getHttpStatus() === 400);
}
$r = $certhis->auth()->otpVerify('test@example.com', '123456');
check('otpVerify → jetons', !empty($r['access_token']) && !empty($r['refresh_token']));
check('on_tokens appelé', count($saved) === 1 && $saved[0]['access_token'] === $r['access_token']);
check('adresse du titulaire', $certhis->getAddress() === '0x00000000000000000000000000000000000000aa');

// 2. appels authentifiés
$me = $certhis->auth()->me();
check('/me avec Bearer', isset($me['id']) && $me['id'] === 42);
$sign = new Sign($certhis);
check('Sign::check() en bearer', $sign->check() === true);
check('bearerParams', $certhis->bearerParams(['index' => 5]) === ['wallet' => '0x00000000000000000000000000000000000000aa', 'sign_message' => 'bearer', 'index' => 5]);

// 3. jeton expiré côté serveur → refresh + rejeu
$old = $certhis->getAccessToken();
$oldRefresh = $certhis->getTokens()['refresh_token'];
raw($api, '/__test/expire', ['token' => $old]);
$me = $certhis->auth()->me();
check('token_expired → refresh puis rejeu', isset($me['id']) && $certhis->getAccessToken() !== $old);
check('refresh_token tourné', $certhis->getTokens()['refresh_token'] !== $oldRefresh);

// 4. expiration anticipée (expires_at passé) → refresh avant l'appel
$certhis->setTokens(['access_token' => $certhis->getAccessToken(), 'expires_at' => time() + 5], false);
$before = $certhis->getAccessToken();
$certhis->auth()->me();
check('jeton bientôt expiré → refresh anticipé', $certhis->getAccessToken() !== $before);

// 5. session révoquée ailleurs → X-Auth-Error → jetons oubliés + exception auth_required
raw($api, '/__test/revoke', ['token' => $certhis->getAccessToken()]);
$saved = [];
$certhis->setTokens(['access_token' => $certhis->getAccessToken()], false); // garde le refresh mais...
try {
    $certhis->auth()->me();
    check('session révoquée → exception', false);
} catch (CerthisException $e) {
    check('session révoquée → 401 auth_required', $e->getHttpStatus() === 401 && $e->getErrorCode() === 'auth_required');
}
check('session révoquée → jetons oubliés + on_tokens(null)', $certhis->getTokens() === null && end($saved) === null);

// 6. logout
$certhis->auth()->otpVerify('test@example.com', '123456');
$certhis->auth()->logout();
check('logout → jetons oubliés', $certhis->getTokens() === null);
check('Sign::check() sans jeton → false', $sign->check('0x00000000000000000000000000000000000000aa') === false);

// 7. mode service (serveur → serveur)
$svc = new Certhis($api, null, ['service_key' => str_repeat('k', 40), 'logger' => false]);
$me = $svc->auth()->me();
check('mode service : jeton obtenu automatiquement', isset($me['id']) && $me['id'] === 7);
raw($api, '/__test/expire', ['token' => $svc->getAccessToken()]);
$me = $svc->auth()->me();
check('mode service : jeton expiré → nouveau jeton de service', isset($me['id']) && $me['id'] === 7);
$bad = new Certhis($api, null, ['service_key' => str_repeat('x', 40), 'logger' => false]);
try {
    $bad->auth()->serviceToken();
    check('mauvaise clé de service → exception', false);
} catch (CerthisException $e) {
    check('mauvaise clé de service → 403 forbidden', $e->getHttpStatus() === 403 && $e->getErrorCode() === 'forbidden');
}

// 8. erreur réseau
$down = new Certhis('http://127.0.0.1:1', null, ['logger' => false]);
try {
    $down->auth()->otpStart('test@example.com');
    check('API injoignable → exception', false);
} catch (CerthisException $e) {
    check('API injoignable → network_error', $e->getErrorCode() === 'network_error' && $e->getHttpStatus() === 0);
}

// 9. aucun secret en clair dans les journaux
$all = implode("\n", $logs);
$leak = strpos($all, '123456') !== false || strpos($all, 'test@example.com') !== false || strpos($all, $old) !== false || strpos($all, $oldRefresh) !== false;
check('journaux sans code, email ni jeton (' . count($logs) . ' lignes)', !$leak && count($logs) > 10);
check('masquage', Certhis::mask('abcdefghijkl') === 'abcd…(12)');

echo "\n" . ($fails ? $fails . ' échec(s)' : 'tout est OK') . "\n";
exit($fails ? 1 : 0);
