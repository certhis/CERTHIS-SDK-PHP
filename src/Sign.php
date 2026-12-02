<?php

namespace Certhis\Sdk;

/**
 * Ancienne connexion par signature wallet (GET /sign + personal_sign + GET /check).
 *
 * @deprecated depuis 2.0 : l'API web2 refuse la signature wallet (LEGACY_SIGN_ALLOWED=0 depuis le 22/11/2026).
 *   Utiliser Certhis::auth() (OTP email, Google, jeton de service). check() reste utilisable pour vérifier
 *   un jeton Bearer : check($wallet) sans signature envoie sign_message=bearer.
 */
class Sign
{
    private $certhis;

    public function __construct($Certhis)
    {
        $this->certhis = $Certhis;
    }

    /** @deprecated message à signer ; inutile en web2 (la signature n'est plus acceptée). */
    public function get($wallet)
    {
        $this->certhis->log('warning', 'Sign::get() est obsolète : la signature wallet est refusée en web2, utilisez auth()');
        try {
            $response = $this->certhis->client()->get('/sign', ['wallet' => $wallet], ['auth' => false]);
            return isset($response['data']) ? $response['data'] : $response;
        } catch (\Exception $e) {
            return $e->getMessage();
        }
    }

    /**
     * true si l'API reconnaît l'appelant pour ce wallet.
     * Sans $signature (ou 'bearer') : vérifie le jeton Bearer courant ($wallet = adresse du jeton par défaut).
     */
    public function check($wallet = null, $signature = null)
    {
        $bearer = $signature === null || $signature === Certhis::BEARER_SIGNATURE;
        if ($bearer) {
            $this->certhis->ensureFreshToken();
            $wallet = $wallet ?: $this->certhis->getAddress();
            $signature = Certhis::BEARER_SIGNATURE;
        } else {
            $this->certhis->log('warning', 'Sign::check() avec signature wallet : refusé par l\'API web2, utilisez auth()');
        }
        try {
            $response = $this->certhis->client()->get('/check', ['wallet' => $wallet, 'sign_message' => $signature], ['auth' => $bearer]);
        } catch (\Exception $e) {
            // avant 2.0 : renvoyait le message (chaîne non vide, donc « vraie » dans un if) → false désormais
            $this->certhis->log('error', 'check en échec', ['error' => $e->getMessage()]);
            return false;
        }
        $ok = is_array($response) && isset($response['connexion']) && ($response['connexion'] === true || $response['connexion'] === 'true');
        $this->certhis->log('debug', 'check', ['mode' => $bearer ? 'bearer' : 'signature', 'connexion' => $ok ? 'oui' : 'non']);
        return $ok;
    }
}
