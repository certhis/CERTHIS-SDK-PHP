<?php

namespace Certhis\Sdk;

/**
 * Client HTTP de l'API Certhis (web2).
 *
 * - envoie `Authorization: Bearer <access_token>` quand un jeton est connu ;
 * - envoie `api_key` / `api_secret` si fournis (intégrations /mint, /provider_access, /dynamic…) ;
 * - jeton expiré (401 token_expired) : un refresh (ou un nouveau jeton de service) puis la requête est rejouée UNE fois ;
 * - jeton refusé ou session révoquée (en-tête X-Auth-Error) : les jetons sont oubliés ; en mode service, un nouveau
 *   jeton est demandé et la requête rejouée UNE fois ;
 * - HTTP >= 400 → CerthisException (code HTTP + code d'erreur de l'API) ;
 * - journalise chaque appel ; les jetons, clés et codes ne sont JAMAIS écrits en clair.
 */
class Client
{
    /** marge avant expiration pour rafraîchir le jeton par anticipation (secondes) */
    const EXPIRY_MARGIN = 30;

    private $certhis;

    public function __construct(Certhis $certhis)
    {
        $this->certhis = $certhis;
    }

    public function get($path, array $query = [], array $opts = [])
    {
        return $this->request('GET', $path, $query, null, $opts);
    }

    public function post($path, $body = [], array $query = [], array $opts = [])
    {
        return $this->request('POST', $path, $query, $body, $opts);
    }

    public function delete($path, array $query = [], array $opts = [])
    {
        return $this->request('DELETE', $path, $query, null, $opts);
    }

    /**
     * Requête vers l'API. Renvoie la réponse JSON décodée (tableau), ou ['raw' => texte] si ce n'est pas du JSON.
     *
     * $opts :
     *   - auth    (bool, défaut true) : envoyer le jeton Bearer (false pour /auth/otp/*, /auth/refresh…) ;
     *   - headers (array) : en-têtes supplémentaires « Nom: valeur » ;
     *   - retry   (bool, interne) : false pour ne pas rejouer après un refresh.
     */
    public function request($method, $path, array $query = [], $body = null, array $opts = [])
    {
        $useAuth = !array_key_exists('auth', $opts) || $opts['auth'];
        $canRetry = !array_key_exists('retry', $opts) || $opts['retry'];

        if ($useAuth) {
            $this->certhis->ensureFreshToken();
        }

        $res = $this->send($method, $path, $query, $body, $opts, $useAuth);

        if ($useAuth && $canRetry && $this->certhis->hasCredentials()) {
            // jeton expiré côté serveur (horloge, TTL) → refresh puis on rejoue une fois
            if ($res['status'] === 401 && $this->errorCode($res['json']) === 'token_expired') {
                $this->certhis->log('info', 'jeton expiré → renouvellement puis nouvel essai', ['route' => $method . ' ' . $path]);
                if ($this->certhis->renewToken()) {
                    $opts['retry'] = false;
                    return $this->request($method, $path, $query, $body, $opts);
                }
            }
            // jeton refusé / session révoquée : l'API a traité la requête en anonyme
            if (!empty($res['auth_error'])) {
                $this->certhis->log('warning', 'jeton refusé par l\'API', ['reason' => $res['auth_error'], 'route' => $method . ' ' . $path]);
                $this->certhis->forgetTokens($res['auth_error']);
                if ($this->certhis->isServiceMode() && $this->certhis->renewToken()) {
                    $opts['retry'] = false;
                    return $this->request($method, $path, $query, $body, $opts);
                }
            }
        }

        if ($res['status'] >= 400) {
            $code = $this->errorCode($res['json']);
            $this->certhis->log('error', 'réponse en erreur', ['route' => $method . ' ' . $path, 'http' => $res['status'], 'error' => $code]);
            throw new CerthisException(
                'Certhis API ' . $method . ' ' . $path . ' : HTTP ' . $res['status'] . ($code ? ' (' . $code . ')' : ''),
                $res['status'],
                $code,
                $res['json']
            );
        }

        return $res['json'] !== null ? $res['json'] : ['raw' => $res['raw']];
    }

    /** Envoi brut : renvoie ['status' => int, 'json' => array|null, 'raw' => string, 'auth_error' => string|null]. */
    private function send($method, $path, array $query, $body, array $opts, $useAuth)
    {
        $url = rtrim($this->certhis->api, '/') . '/' . ltrim($path, '/');
        if (!empty($query)) {
            $url .= (strpos($url, '?') === false ? '?' : '&') . http_build_query($query);
        }

        $headers = ['Accept: application/json'];
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
        }
        if ($useAuth && $this->certhis->getAccessToken()) {
            $headers[] = 'Authorization: Bearer ' . $this->certhis->getAccessToken();
        }
        if ($this->certhis->apikey) {
            $headers[] = 'api_key: ' . $this->certhis->apikey;
        }
        if ($this->certhis->apisecret) {
            $headers[] = 'api_secret: ' . $this->certhis->apisecret;
        }
        if (!empty($opts['headers'])) {
            foreach ($opts['headers'] as $h) {
                $headers[] = $h;
            }
        }

        $authError = null;
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_TIMEOUT, $this->certhis->timeout);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 10);
        curl_setopt($ch, CURLOPT_USERAGENT, 'certhis-sdk-php/' . Certhis::VERSION);
        curl_setopt($ch, CURLOPT_HEADERFUNCTION, function ($ch, $line) use (&$authError) {
            if (stripos($line, 'x-auth-error:') === 0) {
                $authError = trim(substr($line, strlen('x-auth-error:')));
            }
            return strlen($line);
        });
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
        }

        $t0 = microtime(true);
        $raw = curl_exec($ch);
        $ms = (int) round((microtime(true) - $t0) * 1000);

        if ($raw === false) {
            $err = curl_error($ch);
            curl_close($ch);
            $this->certhis->log('error', 'requête impossible', ['route' => $method . ' ' . $path, 'error' => $err, 'ms' => $ms]);
            throw new CerthisException('Certhis API ' . $method . ' ' . $path . ' : ' . $err, 0, 'network_error');
        }

        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        $json = json_decode($raw, true);
        if (!is_array($json)) {
            $json = null;
        }

        $this->certhis->log('debug', 'appel API', [
            'route' => $method . ' ' . $path,
            'http' => $status,
            'ms' => $ms,
            'bearer' => $useAuth && $this->certhis->getAccessToken() ? 'oui' : 'non',
            'auth_error' => $authError
        ]);

        return ['status' => $status, 'json' => $json, 'raw' => $raw, 'auth_error' => $authError ?: null];
    }

    private function errorCode($json)
    {
        if (!is_array($json)) {
            return null;
        }
        if (!empty($json['error']) && is_string($json['error'])) {
            return $json['error'];
        }
        if (!empty($json['message']) && is_string($json['message']) && strpos($json['message'], 'error: ') === 0) {
            return substr($json['message'], 7);
        }
        return null;
    }
}
