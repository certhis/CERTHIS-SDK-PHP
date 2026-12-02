<?php

namespace Certhis\Sdk;

/**
 * Authentification web2 de l'API Certhis (remplace GET /sign + signature wallet + GET /check).
 *
 * Utilisateur (email) :
 *   otpStart($email)          → un code à 6 chiffres part par email ;
 *   otpVerify($email, $code)  → jetons enregistrés dans Certhis (access 24 h + refresh avec rotation) ;
 *   refresh(), logout(), logoutAll(), me(), sessions(), revokeSession($id).
 *
 * Google : googleUrl($returnTo, $codeChallenge) → redirection ; au retour, exchange($code, $codeVerifier).
 *   pkce() fournit la paire verifier/challenge (garder le verifier en session).
 *
 * Serveur → serveur : serviceToken($serviceKey, $userId) (clé AUTH_SERVICE_ACCOUNTS côté API, pas de refresh :
 *   le SDK en redemande un quand il expire), introspect($serviceKey, $token).
 */
class Auth
{
    private $certhis;

    public function __construct(Certhis $certhis)
    {
        $this->certhis = $certhis;
    }

    /** Envoie le code de connexion par email. → ['sent' => true, 'expires_in' => s] */
    public function otpStart($email)
    {
        $this->certhis->log('info', 'OTP : envoi du code', ['email_hash' => self::emailHash($email)]);
        return $this->data($this->certhis->client()->post('/auth/otp/start', ['email' => $email], [], ['auth' => false]));
    }

    /** Vérifie le code reçu par email ; enregistre et renvoie les jetons + user {id, address, email}. */
    public function otpVerify($email, $code)
    {
        $this->certhis->log('info', 'OTP : vérification du code', ['email_hash' => self::emailHash($email)]);
        $data = $this->data($this->certhis->client()->post('/auth/otp/verify', ['email' => $email, 'code' => (string) $code], [], ['auth' => false]));
        $this->certhis->setTokens($data);
        $this->certhis->log('info', 'connecté', ['user_id' => isset($data['user']['id']) ? $data['user']['id'] : null]);
        return $data;
    }

    /** Nouveau jeton d'accès (le refresh_token tourne : l'ancien n'est plus valable). */
    public function refresh($refreshToken = null)
    {
        if ($refreshToken === null) {
            $t = $this->certhis->getTokens();
            $refreshToken = $t ? $t['refresh_token'] : null;
        }
        if (!$refreshToken) {
            throw new CerthisException('Aucun refresh_token disponible', 401, 'refresh_missing');
        }
        $this->certhis->log('info', 'refresh du jeton');
        $data = $this->data($this->certhis->client()->post('/auth/refresh', ['refresh_token' => $refreshToken], [], ['auth' => false]));
        $this->certhis->setTokens($data);
        return $data;
    }

    /** Révoque la session courante puis oublie les jetons localement (même si l'appel réseau échoue). */
    public function logout()
    {
        try {
            if ($this->certhis->getAccessToken()) {
                $this->certhis->client()->post('/auth/logout', new \stdClass(), [], ['retry' => false]);
            }
        } catch (CerthisException $e) {
            $this->certhis->log('warning', 'logout côté API en échec, jetons oubliés quand même', ['http' => $e->getHttpStatus(), 'error' => $e->getErrorCode()]);
        }
        $this->certhis->forgetTokens('logout');
        return true;
    }

    /** Révoque toutes les sessions du compte. → ['revoked' => n] */
    public function logoutAll()
    {
        $data = $this->data($this->certhis->client()->post('/auth/logout-all', new \stdClass()));
        $this->certhis->forgetTokens('logout_all');
        return $data;
    }

    /** Profil du titulaire du jeton : {id, address, email, pseudo, amr, collections}. Remplace /check et /user?wallet. */
    public function me()
    {
        return $this->data($this->certhis->client()->get('/me'));
    }

    public function sessions()
    {
        return $this->data($this->certhis->client()->get('/me/sessions'));
    }

    public function revokeSession($sessionId)
    {
        return $this->data($this->certhis->client()->delete('/me/sessions/' . rawurlencode($sessionId)));
    }

    // ---------------------------------------------------------------- Google

    /** Paire PKCE : garder 'verifier' en session, passer 'challenge' à googleUrl(). */
    public static function pkce()
    {
        $verifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        return ['verifier' => $verifier, 'challenge' => $challenge];
    }

    /**
     * URL vers laquelle rediriger le navigateur. L'hôte de $returnTo doit être dans AUTH_RETURN_TO_HOSTS côté API.
     * Au retour, le code arrive dans le FRAGMENT (#auth_code=… ou #auth_error=…), que le serveur PHP ne voit pas :
     * la page de retour doit le relire en JavaScript et le renvoyer au serveur, qui appelle exchange().
     */
    public function googleUrl($returnTo, $codeChallenge)
    {
        return $this->certhis->api . '/auth/google?' . http_build_query([
            'return_to' => $returnTo,
            'code_challenge' => $codeChallenge
        ]);
    }

    /** Code à usage unique (60 s) reçu au retour de Google → jetons. */
    public function exchange($code, $codeVerifier)
    {
        $this->certhis->log('info', 'Google : échange du code');
        $data = $this->data($this->certhis->client()->post('/auth/exchange', ['code' => $code, 'code_verifier' => $codeVerifier], [], ['auth' => false]));
        $this->certhis->setTokens($data);
        return $data;
    }

    // ---------------------------------------------------------------- serveur → serveur

    /**
     * Jeton d'accès au nom d'un compte autorisé pour cette clé de service (en-tête x-service-key).
     * → ['access_token', 'token_type', 'expires_in', 'user' => {id, address, email}] ; pas de refresh_token.
     */
    public function serviceToken($serviceKey = null, $userId = null)
    {
        $serviceKey = $serviceKey ?: $this->certhis->getServiceKey();
        $userId = $userId !== null ? $userId : $this->certhis->getServiceUserId();
        if (!$serviceKey) {
            throw new CerthisException('Clé de service absente (option service_key)', 0, 'service_key_missing');
        }
        $this->certhis->log('info', 'demande de jeton de service', ['user_id' => $userId]);
        $body = $userId !== null ? ['user_id' => $userId] : new \stdClass();
        $data = $this->data($this->certhis->client()->post('/auth/service-token', $body, [], [
            'auth' => false,
            'headers' => ['x-service-key: ' . $serviceKey]
        ]));
        $this->certhis->setTokens($data);
        return $data;
    }

    /** Vérifie un jeton d'accès reçu d'un front (clé AUTH_INTROSPECT_KEYS). → ['active' => bool, 'sub', 'addr', 'sid', 'exp'] */
    public function introspect($serviceKey, $token)
    {
        $res = $this->certhis->client()->post('/auth/introspect', ['token' => $token], [], [
            'auth' => false,
            'headers' => ['x-service-key: ' . $serviceKey]
        ]);
        $this->certhis->log('debug', 'introspection', ['active' => !empty($res['active']) ? 'oui' : 'non']);
        return $res;
    }

    // ---------------------------------------------------------------- interne

    /** Les routes /auth répondent {status, data} ; status=false sans code HTTP d'erreur → exception aussi. */
    private function data($res)
    {
        if (is_array($res) && array_key_exists('status', $res) && $res['status'] === false) {
            $code = isset($res['error']) ? $res['error'] : null;
            throw new CerthisException('Certhis auth : ' . ($code ?: 'erreur'), 400, $code, $res);
        }
        return is_array($res) && array_key_exists('data', $res) ? $res['data'] : $res;
    }

    /** Empreinte courte de l'email pour les journaux (pas d'email en clair dans les logs). */
    public static function emailHash($email)
    {
        return substr(hash('sha256', strtolower(trim((string) $email))), 0, 12);
    }
}
