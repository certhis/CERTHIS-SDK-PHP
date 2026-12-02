<?php

namespace Certhis\Sdk;

/**
 * Point d'entrée du SDK : configuration, jetons web2 et journalisation.
 *
 *   $certhis = new Certhis('https://api.certhis.io', $apiKey, [
 *       'api_secret'      => '...',            // en-tête api_secret (routes /mint, /provider_access…)
 *       'access_token'    => '...',            // jetons déjà obtenus (ex. relus en session / en base)
 *       'refresh_token'   => '...',
 *       'on_tokens'       => function ($tokens) { ... },  // appelé à chaque nouveau jeton (null = déconnecté)
 *       'service_key'     => '...',            // mode serveur → serveur (POST /auth/service-token)
 *       'service_user_id' => 123,              // compte incarné (facultatif si la clé n'en autorise qu'un)
 *       'logger'          => function ($level, $message, array $context) { ... }, // false = muet
 *       'log_level'       => 'info',           // debug | info | warning | error
 *       'timeout'         => 30,
 *   ]);
 *
 *   $certhis->auth()->otpStart('client@exemple.fr');
 *   $certhis->auth()->otpVerify('client@exemple.fr', '123456');
 *   $me = $certhis->auth()->me();
 *   $certhis->client()->get('/collection', $certhis->bearerParams());
 */
class Certhis
{
    const VERSION = '2.0.0';

    /** marqueur attendu par les routes signées quand l'identité vient du jeton Bearer */
    const BEARER_SIGNATURE = 'bearer';

    private static $LEVELS = ['debug' => 0, 'info' => 1, 'warning' => 2, 'error' => 3];

    public $api;
    public $apikey;
    public $apisecret;
    public $timeout = 30;

    private $accessToken;
    private $refreshToken;
    private $expiresAt;
    private $user;
    private $serviceKey;
    private $serviceUserId;
    private $onTokens;
    private $logger;
    private $logLevel = 'info';

    private $client;
    private $auth;
    private $renewing = false;

    public function __construct($api = 'https://api.certhis.io', $apikey = null, array $options = [])
    {
        $this->api = rtrim($api ?: 'https://api.certhis.io', '/');
        $this->apikey = $apikey;
        $this->apisecret = isset($options['api_secret']) ? $options['api_secret'] : null;
        if (!empty($options['timeout'])) {
            $this->timeout = (int) $options['timeout'];
        }
        $this->serviceKey = isset($options['service_key']) ? $options['service_key'] : null;
        $this->serviceUserId = isset($options['service_user_id']) ? $options['service_user_id'] : null;
        $this->onTokens = isset($options['on_tokens']) && is_callable($options['on_tokens']) ? $options['on_tokens'] : null;
        if (array_key_exists('logger', $options)) {
            $this->logger = $options['logger'];
        }
        if (!empty($options['log_level']) && isset(self::$LEVELS[$options['log_level']])) {
            $this->logLevel = $options['log_level'];
        }
        if (!empty($options['access_token']) || !empty($options['refresh_token'])) {
            $this->setTokens([
                'access_token' => isset($options['access_token']) ? $options['access_token'] : null,
                'refresh_token' => isset($options['refresh_token']) ? $options['refresh_token'] : null,
                'expires_at' => isset($options['expires_at']) ? $options['expires_at'] : null,
                'user' => isset($options['user']) ? $options['user'] : null
            ], false);
        }
        $this->log('debug', 'SDK initialisé', [
            'api' => $this->api,
            'version' => self::VERSION,
            'api_key' => $this->apikey ? 'oui' : 'non',
            'jeton' => $this->accessToken ? 'oui' : 'non',
            'mode_service' => $this->isServiceMode() ? 'oui' : 'non'
        ]);
    }

    public function client()
    {
        if (!$this->client) {
            $this->client = new Client($this);
        }
        return $this->client;
    }

    public function auth()
    {
        if (!$this->auth) {
            $this->auth = new Auth($this);
        }
        return $this->auth;
    }

    // ---------------------------------------------------------------- jetons

    /**
     * Enregistre des jetons : réponse de /auth/otp/verify, /auth/refresh, /auth/exchange, /auth/service-token,
     * ou jetons relus depuis le stockage de l'application.
     * Accepte expires_in (secondes) ou expires_at (timestamp) ; à défaut, l'expiration est lue dans le JWT.
     */
    public function setTokens(array $t, $notify = true)
    {
        $this->accessToken = !empty($t['access_token']) ? $t['access_token'] : null;
        if (array_key_exists('refresh_token', $t) && !empty($t['refresh_token'])) {
            $this->refreshToken = $t['refresh_token'];
        }
        if (!empty($t['expires_at'])) {
            $this->expiresAt = (int) $t['expires_at'];
        } elseif (!empty($t['expires_in'])) {
            $this->expiresAt = time() + (int) $t['expires_in'];
        } else {
            $this->expiresAt = self::jwtExpiry($this->accessToken);
        }
        if (!empty($t['user'])) {
            $this->user = $t['user'];
        }
        $this->log('debug', 'jetons enregistrés', [
            'access_token' => $this->accessToken ? 'oui' : 'non',
            'refresh_token' => $this->refreshToken ? 'oui' : 'non',
            'expire_dans_s' => $this->expiresAt ? $this->expiresAt - time() : null,
            'user_id' => is_array($this->user) && isset($this->user['id']) ? $this->user['id'] : null
        ]);
        if ($notify && $this->onTokens) {
            call_user_func($this->onTokens, $this->getTokens());
        }
    }

    /** Jetons courants, à stocker côté application (session, base…) ; null si aucun. */
    public function getTokens()
    {
        if (!$this->accessToken && !$this->refreshToken) {
            return null;
        }
        return [
            'access_token' => $this->accessToken,
            'refresh_token' => $this->refreshToken,
            'expires_at' => $this->expiresAt,
            'user' => $this->user
        ];
    }

    public function getAccessToken()
    {
        return $this->accessToken;
    }

    public function getUser()
    {
        return $this->user;
    }

    /** Adresse (identifiant opaque) du titulaire du jeton : c'est la valeur à passer dans « wallet ». */
    public function getAddress()
    {
        if (is_array($this->user) && !empty($this->user['address'])) {
            return $this->user['address'];
        }
        $p = self::jwtPayload($this->accessToken);
        return $p && !empty($p['addr']) ? $p['addr'] : null;
    }

    public function forgetTokens($reason = 'logout')
    {
        $had = $this->accessToken || $this->refreshToken;
        $this->accessToken = null;
        $this->refreshToken = null;
        $this->expiresAt = null;
        $this->user = null;
        $this->log('info', 'jetons oubliés', ['raison' => $reason]);
        if ($had && $this->onTokens) {
            call_user_func($this->onTokens, null);
        }
    }

    public function isServiceMode()
    {
        return !empty($this->serviceKey);
    }

    public function getServiceKey()
    {
        return $this->serviceKey;
    }

    public function getServiceUserId()
    {
        return $this->serviceUserId;
    }

    /** Peut-on (re)obtenir un jeton sans intervention de l'utilisateur ? */
    public function hasCredentials()
    {
        return $this->isServiceMode() || !empty($this->refreshToken) || !empty($this->accessToken);
    }

    /** Avant chaque appel authentifié : jeton absent (mode service) ou bientôt expiré → renouvellement. */
    public function ensureFreshToken()
    {
        if ($this->renewing) {
            return;
        }
        $missing = !$this->accessToken && ($this->isServiceMode() || $this->refreshToken);
        $expiring = $this->accessToken && $this->expiresAt && $this->expiresAt - Client::EXPIRY_MARGIN <= time();
        if ($missing || $expiring) {
            $this->log('debug', $missing ? 'pas de jeton → obtention' : 'jeton bientôt expiré → renouvellement');
            $this->renewToken();
        }
    }

    /** Refresh (utilisateur) ou nouveau jeton de service. true si un jeton valide a été obtenu. */
    public function renewToken()
    {
        if ($this->renewing) {
            return false;
        }
        $this->renewing = true;
        try {
            if ($this->isServiceMode()) {
                $this->auth()->serviceToken($this->serviceKey, $this->serviceUserId);
                return true;
            }
            if ($this->refreshToken) {
                $this->auth()->refresh();
                return true;
            }
            $this->log('warning', 'jeton expiré et aucun refresh_token : reconnexion nécessaire');
            $this->forgetTokens('expired');
            return false;
        } catch (CerthisException $e) {
            $this->log('error', 'renouvellement du jeton impossible', ['http' => $e->getHttpStatus(), 'error' => $e->getErrorCode()]);
            // 409 = refresh concurrent (un autre processus vient de tourner le jeton) : on ne jette pas la session
            if ($e->getHttpStatus() !== 409 && $e->getHttpStatus() !== 0) {
                $this->forgetTokens('refresh_failed');
            }
            return false;
        } finally {
            $this->renewing = false;
        }
    }

    /**
     * Paramètres « wallet + sign_message » attendus par les routes signées (collection, user, label, crm…) :
     * en web2, sign_message=bearer et l'identité vient du jeton. Le wallet doit être celui du jeton.
     */
    public function bearerParams(array $extra = [])
    {
        $this->ensureFreshToken();
        $address = $this->getAddress();
        if (!$address) {
            throw new CerthisException('Aucun jeton Certhis : connectez-vous (auth()->otpVerify, serviceToken…) avant cet appel', 401, 'auth_required');
        }
        return array_merge(['wallet' => $address, 'sign_message' => self::BEARER_SIGNATURE], $extra);
    }

    // ---------------------------------------------------------------- journal

    /**
     * Journal du SDK. Les valeurs sensibles (jetons, clés, codes, secrets, signatures) sont masquées.
     * Par défaut : error_log() à partir du niveau « info ». Option logger=false pour couper.
     */
    public function log($level, $message, array $context = [])
    {
        if ($this->logger === false) {
            return;
        }
        $lvl = isset(self::$LEVELS[$level]) ? self::$LEVELS[$level] : 1;
        if ($lvl < self::$LEVELS[$this->logLevel]) {
            return;
        }
        $context = self::maskContext($context);
        if (is_callable($this->logger)) {
            call_user_func($this->logger, $level, $message, $context);
            return;
        }
        error_log('[certhis-sdk] ' . $level . ' ' . $message . ($context ? ' ' . json_encode($context, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) : ''));
    }

    public static function maskContext(array $context)
    {
        foreach ($context as $k => $v) {
            if (is_array($v)) {
                $context[$k] = self::maskContext($v);
            } elseif (is_string($v) && preg_match('/token|secret|key|code|password|signature|sign_message|verifier/i', (string) $k) && !in_array($v, ['oui', 'non'], true)) {
                $context[$k] = self::mask($v);
            }
        }
        return $context;
    }

    /** « abcd…(32) » : assez pour recouper deux journaux, jamais la valeur. */
    public static function mask($value)
    {
        $value = (string) $value;
        if ($value === '') {
            return '';
        }
        return substr($value, 0, 4) . '…(' . strlen($value) . ')';
    }

    // ---------------------------------------------------------------- JWT (lecture seule, sans vérification)

    public static function jwtPayload($jwt)
    {
        if (!$jwt || substr_count($jwt, '.') !== 2) {
            return null;
        }
        $part = explode('.', $jwt)[1];
        $json = base64_decode(strtr($part, '-_', '+/') . str_repeat('=', (4 - strlen($part) % 4) % 4));
        $p = json_decode($json, true);
        return is_array($p) ? $p : null;
    }

    public static function jwtExpiry($jwt)
    {
        $p = self::jwtPayload($jwt);
        return $p && !empty($p['exp']) ? (int) $p['exp'] : null;
    }
}
