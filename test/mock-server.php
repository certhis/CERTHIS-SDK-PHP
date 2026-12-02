<?php
/**
 * Faux API-CERTHIS pour les tests du SDK (php -S 127.0.0.1:PORT test/mock-server.php).
 * Reproduit les formes de réponse de core/auth (OTP, refresh avec rotation, service-token, /me, /check bearer,
 * 401 token_expired, X-Auth-Error). État dans un fichier temporaire.
 */
$stateFile = sys_get_temp_dir() . '/certhis-sdk-mock-state.json';
$state = file_exists($stateFile) ? json_decode(file_get_contents($stateFile), true) : [];
$state += ['refresh' => [], 'access' => [], 'expired' => [], 'revoked' => [], 'calls' => []];

$method = $_SERVER['REQUEST_METHOD'];
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$body = json_decode(file_get_contents('php://input'), true) ?: [];
$auth = isset($_SERVER['HTTP_AUTHORIZATION']) ? preg_replace('/^Bearer\s+/i', '', $_SERVER['HTTP_AUTHORIZATION']) : null;
$state['calls'][] = $method . ' ' . $path . ($auth ? ' [bearer]' : '');

function jwt($sub, $addr, $exp)
{
    $b = function ($a) { return rtrim(strtr(base64_encode(json_encode($a)), '+/', '-_'), '='); };
    return $b(['alg' => 'ES256', 'typ' => 'JWT']) . '.' . $b(['sub' => (string) $sub, 'addr' => $addr, 'exp' => $exp, 'sid' => bin2hex(random_bytes(4))]) . '.sig';
}
function out($code, $data, $headers = [])
{
    global $state, $stateFile;
    file_put_contents($stateFile, json_encode($state));
    http_response_code($code);
    header('Content-Type: application/json');
    foreach ($headers as $h) header($h);
    echo json_encode($data);
    exit;
}
function issue($user)
{
    global $state;
    $a = jwt($user['id'], $user['address'], time() + 86400);
    $r = bin2hex(random_bytes(16));
    $state['access'][$a] = $user;
    $state['refresh'][$r] = $user;
    return ['access_token' => $a, 'token_type' => 'Bearer', 'expires_in' => 86400, 'refresh_token' => $r, 'user' => $user];
}
$USER = ['id' => 42, 'address' => '0x00000000000000000000000000000000000000aa', 'email' => 'test@example.com'];
$SERVICE_KEY = str_repeat('k', 40);

// identité de la requête (comme authenticate.js)
$who = null;
if ($auth) {
    if (in_array($auth, $state['expired'], true)) out(401, ['status' => false, 'message' => 'error: token_expired', 'error' => 'token_expired', 'data' => []]);
    if (isset($state['access'][$auth]) && !in_array($auth, $state['revoked'], true)) $who = $state['access'][$auth];
    else header('X-Auth-Error: ' . (in_array($auth, $state['revoked'], true) ? 'session_revoked' : 'invalid_token'));
}

switch ("$method $path") {
    case 'POST /auth/otp/start':
        if (empty($body['email']) || strpos($body['email'], '@') === false) out(400, ['status' => false, 'message' => 'error: invalid_email', 'error' => 'invalid_email', 'data' => []]);
        out(200, ['status' => true, 'data' => ['sent' => true, 'expires_in' => 600]]);
    case 'POST /auth/otp/verify':
        if (($body['code'] ?? '') !== '123456') out(400, ['status' => false, 'message' => 'error: invalid_code', 'error' => 'invalid_code', 'data' => []]);
        out(200, ['status' => true, 'data' => issue($USER)]);
    case 'POST /auth/refresh':
        $r = $body['refresh_token'] ?? '';
        if (!isset($state['refresh'][$r])) out(401, ['status' => false, 'message' => 'error: refresh_invalid', 'error' => 'refresh_invalid', 'data' => []]);
        unset($state['refresh'][$r]); // rotation
        out(200, ['status' => true, 'data' => issue($USER)]);
    case 'POST /auth/service-token':
        if (($_SERVER['HTTP_X_SERVICE_KEY'] ?? '') !== $SERVICE_KEY) out(403, ['status' => false, 'message' => 'error: forbidden', 'error' => 'forbidden', 'data' => []]);
        $t = issue(['id' => 7, 'address' => '0x00000000000000000000000000000000000000bb', 'email' => null]);
        unset($t['refresh_token']);
        $t['expires_in'] = 900;
        out(200, ['status' => true, 'data' => $t]);
    case 'POST /auth/logout':
        if (!$who) out(401, ['status' => false, 'message' => 'error: auth_required', 'error' => 'auth_required', 'data' => []]);
        $state['revoked'][] = $auth;
        out(200, ['status' => true, 'data' => ['logged_out' => true]]);
    case 'GET /me':
        if (!$who) out(401, ['status' => false, 'message' => 'error: auth_required', 'error' => 'auth_required', 'data' => []]);
        out(200, ['status' => true, 'data' => $who + ['collections' => []]]);
    case 'GET /check':
        $ok = $who && ($_GET['sign_message'] ?? '') === 'bearer' && strtolower($_GET['wallet'] ?? '') === strtolower($who['address']);
        if (!$ok) out(200, ['status' => false, 'message' => 'permission denied']);
        out(200, ['status' => true, 'message' => 'good signature', 'connexion' => true]);
    // outils de test
    case 'POST /__test/expire':
        $state['expired'][] = $body['token'];
        out(200, ['ok' => true]);
    case 'POST /__test/revoke':
        $state['revoked'][] = $body['token'];
        out(200, ['ok' => true]);
    case 'GET /__test/calls':
        out(200, $state['calls']);
}
out(404, ['status' => false, 'message' => 'error: not_found', 'error' => 'not_found']);
