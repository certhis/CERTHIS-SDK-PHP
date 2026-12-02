<?php
/** E2E du SDK contre le VRAI module d'auth d'API-CERTHIS (harness.js). lancé par run.sh */
spl_autoload_register(function ($c) { $p = 'Certhis\\Sdk\\'; if (strpos($c, $p) === 0) { $f = __DIR__ . '/../../src/' . substr($c, strlen($p)) . '.php'; if (file_exists($f)) require $f; } });
use Certhis\Sdk\Certhis; use Certhis\Sdk\CerthisException; use Certhis\Sdk\Sign; use Certhis\Sdk\Auth;

$A = 'http://127.0.0.1:8941'; $B = 'http://127.0.0.1:8942';
$SK = getenv('SK'); $IK = getenv('IK');
$fails = 0; $logs = [];
function ok($l, $c) { global $fails; echo ($c ? 'OK ' : 'KO ') . $l . "\n"; if (!$c) $fails++; }
function http($m, $url, $body = null) { $ch = curl_init($url); curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => $m, CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => ['Content-Type: application/json']]); if ($body !== null) curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body)); $r = curl_exec($ch); curl_close($ch); return json_decode($r, true); }
function code($api, $email) { return http('GET', $api . '/__test/otp?email=' . urlencode($email))['code']; }
function expectErr($l, $fn, $http, $code) { try { $fn(); ok($l . ' → exception attendue', false); } catch (CerthisException $e) { ok($l . " → HTTP $http $code", $e->getHttpStatus() === $http && $e->getErrorCode() === $code); if ($e->getHttpStatus() !== $http || $e->getErrorCode() !== $code) echo "   reçu : HTTP {$e->getHttpStatus()} {$e->getErrorCode()}\n"; } }
$logger = function ($lvl, $msg, $ctx) use (&$logs) { $logs[] = "$lvl $msg " . json_encode($ctx, JSON_UNESCAPED_UNICODE); };
$saved = null;
$mk = function ($api, $extra = []) use ($logger, &$saved) { return new Certhis($api, null, $extra + ['logger' => $logger, 'log_level' => 'debug', 'on_tokens' => function ($t) use (&$saved) { $saved = $t; }]); };

echo "== 1. connexion OTP (compte créé à la volée)\n";
$email = 'sdk-e2e-' . bin2hex(random_bytes(3)) . '@example.com';
$c = $mk($A);
$r = $c->auth()->otpStart($email);
ok('otpStart → sent + expires_in', !empty($r['sent']) && $r['expires_in'] === 600);
expectErr('mauvais code', function () use ($c, $email) { $c->auth()->otpVerify($email, '000000'); }, 400, 'invalid_code');
$code = code($A, $email);
$r = $c->auth()->otpVerify($email, $code);
$jwt = Certhis::jwtPayload($r['access_token']);
ok('otpVerify → JWT réel (aud certhis, amr otp, exp ~24 h)', $jwt['aud'] === 'certhis' && in_array('otp', (array) $jwt['amr'], true) && abs($jwt['exp'] - time() - 86400) < 60);
ok('expires_at calculé', abs($c->getTokens()['expires_at'] - time() - 86400) < 60);
ok('on_tokens reçoit les jetons', $saved && $saved['refresh_token'] === $r['refresh_token']);
expectErr('code déjà consommé', function () use ($c, $email, $code) { $c->auth()->otpVerify($email, $code); }, 400, 'invalid_code');

echo "== 2. appels authentifiés\n";
$me = $c->auth()->me();
ok('/me → même compte et adresse', $me['id'] === $r['user']['id'] && $me['address'] === $c->getAddress() && $me['email'] === $email);
ok('Sign::check() via Bearer', (new Sign($c))->check() === true);
ok('Sign::check() avec un autre wallet → false', (new Sign($c))->check('0x00000000000000000000000000000000000000Cc') === false);
ok('Sign::check() avec une signature wallet → false (legacy coupé)', (new Sign($c))->check($c->getAddress(), '0xdeadbeef') === false);
$p = $c->bearerParams(['index' => 1]);
ok('bearerParams', $p['wallet'] === $me['address'] && $p['sign_message'] === 'bearer');
ok('sessions() liste la session', count($c->auth()->sessions()) === 1);

echo "== 3. persistance : nouvelle instance avec les jetons sauvegardés\n";
$c2 = $mk($A, ['access_token' => $saved['access_token'], 'refresh_token' => $saved['refresh_token']]);
ok('jetons relus → /me', $c2->auth()->me()['id'] === $me['id']);

echo "== 4. refresh avec rotation\n";
$oldRefresh = $c->getTokens()['refresh_token']; $oldAccess = $c->getAccessToken();
$c->auth()->refresh();
ok('nouveaux jetons', $c->getAccessToken() !== $oldAccess && $c->getTokens()['refresh_token'] !== $oldRefresh);
expectErr('ancien refresh rejoué aussitôt (onglets concurrents)', function () use ($c, $oldRefresh) { $c->auth()->refresh($oldRefresh); }, 409, 'refresh_race');
ok('le SDK garde la session après un 409', $c->getTokens() !== null && $c->auth()->me()['id'] === $me['id']);

echo "== 5. session révoquée ailleurs (X-Auth-Error)\n";
http('POST', $A . '/__test/revoke-user', ['user_id' => $me['id']]);
expectErr('/me après révocation', function () use ($c) { $c->auth()->me(); }, 401, 'auth_required');
ok('jetons oubliés + on_tokens(null)', $c->getTokens() === null && $saved === null);

echo "== 6. logout / logoutAll / revokeSession / introspect\n";
$c = $mk($A); $c->auth()->otpStart($email); $c->auth()->otpVerify($email, code($A, $email));
$tok = $c->getAccessToken();
$i = $c->auth()->introspect($IK, $tok);
ok('introspect → active + adresse', $i['active'] === true && strtolower($i['addr']) === strtolower($c->getAddress()));
expectErr('introspect mauvaise clé', function () use ($c, $tok) { $c->auth()->introspect(str_repeat('0', 48), $tok); }, 403, 'forbidden');
$c->auth()->logout();
ok('logout → jetons locaux oubliés', $c->getTokens() === null);
ok('logout → session révoquée côté API (introspect inactive)', $c->auth()->introspect($IK, $tok)['active'] === false);
$c3 = $mk($A, ['access_token' => $tok]);
expectErr('ancien jeton après logout', function () use ($c3) { $c3->auth()->me(); }, 401, 'auth_required');
$c = $mk($A); $c->auth()->otpStart($email); $c->auth()->otpVerify($email, code($A, $email));
$d = $mk($A); $d->auth()->otpStart($email); $d->auth()->otpVerify($email, code($A, $email));
$list = $c->auth()->sessions();
$other = null; foreach ($list as $s) if (empty($s['current'])) $other = $s['id'];
ok('2 sessions, une courante', count($list) === 2 && $other !== null);
$c->auth()->revokeSession($other);
expectErr("l'autre appareil est déconnecté", function () use ($d) { $d->auth()->me(); }, 401, 'auth_required');
$r = $c->auth()->logoutAll();
ok('logoutAll → revoked ≥ 1 et jetons oubliés', $r['revoked'] >= 1 && $c->getTokens() === null);

echo "== 7. mode service (serveur → serveur)\n";
$s = $mk($A, ['service_key' => $SK]);
ok('jeton de service obtenu tout seul → compte 1', $s->auth()->me()['id'] === 1);
ok('amr service, pas de refresh_token', in_array('service', (array) Certhis::jwtPayload($s->getAccessToken())['amr'], true) && empty($s->getTokens()['refresh_token']));
ok('Sign::check() en mode service', (new Sign($s))->check() === true);
expectErr('clé inconnue', function () use ($mk, $A) { $mk($A, ['service_key' => str_repeat('z', 48)])->auth()->serviceToken(); }, 403, 'forbidden');
expectErr('compte hors liste blanche', function () use ($mk, $A, $SK) { $mk($A, ['service_key' => $SK])->auth()->serviceToken(null, 2); }, 403, 'user_not_allowed');
http('POST', $A . '/__test/revoke-user', ['user_id' => 1]);
ok('session de service révoquée → nouveau jeton + rejeu automatique', $s->auth()->me()['id'] === 1);

echo "== 8. expiration réelle (jetons de 2 s, tolérance 0)\n";
$e = $mk($B); $e->auth()->otpStart($email); $e->auth()->otpVerify($email, code($B, $email));
$t1 = $e->getAccessToken(); $e->setTokens(['access_token' => $t1, 'expires_at' => time() + 3600], false); // le SDK croit le jeton valide
sleep(3);
$n0 = count($logs);
ok('serveur 401 token_expired → refresh + rejeu', $e->auth()->me()['email'] === $email && $e->getAccessToken() !== $t1);
ok('le journal montre le rejeu', (bool) preg_grep('/jeton expiré → renouvellement/', array_slice($logs, $n0)));
$t2 = $e->getAccessToken(); sleep(3);
ok('expiration anticipée (expires_in < marge) → refresh avant appel', $e->auth()->me()['email'] === $email && $e->getAccessToken() !== $t2);
$s2 = $mk($B, ['service_key' => $SK]); $s2->auth()->me(); $st = $s2->getAccessToken(); sleep(3);
ok('mode service : jeton expiré → nouveau jeton', $s2->auth()->me()['id'] === 1 && $s2->getAccessToken() !== $st);

echo "== 9. Google (sans identifiants Google configurés)\n";
$pk = Auth::pkce();
ok('pkce : challenge = base64url(sha256(verifier))', $pk['challenge'] === rtrim(strtr(base64_encode(hash('sha256', $pk['verifier'], true)), '+/', '-_'), '=') && strlen($pk['verifier']) === 43);
$url = $c->auth()->googleUrl('http://localhost/retour', $pk['challenge']);
ok('googleUrl', strpos($url, $A . '/auth/google?return_to=http%3A%2F%2Flocalhost%2Fretour&code_challenge=') === 0);
expectErr('exchange code inconnu', function () use ($c, $pk) { $c->auth()->exchange('inconnu', $pk['verifier']); }, 400, 'invalid_code');

echo "== 10. compte verrouillé\n";
$v = $mk($A); $v->auth()->otpStart('bloque@example.com');
expectErr('otpVerify compte verrouillé', function () use ($v, $A) { $v->auth()->otpVerify('bloque@example.com', code($A, 'bloque@example.com')); }, 403, 'account_locked');

echo "== 11. journaux\n";
$all = implode("\n", $logs);
$leak = false;
foreach ([$SK, $IK, $email, $code, $oldRefresh, $oldAccess, $tok] as $secret) if ($secret && strpos($all, $secret) !== false) { $leak = true; echo "   fuite : " . substr($secret, 0, 6) . "…\n"; }
ok(count($logs) . ' lignes de journal, aucune clé / email / code / jeton en clair', !$leak);

echo "\n" . ($fails ? "$fails ÉCHEC(S)" : 'TOUT EST OK') . "\n"; exit($fails ? 1 : 0);
