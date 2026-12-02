<?php

namespace Certhis\Sdk;

/**
 * Erreur renvoyée par l'API Certhis (ou par le transport HTTP).
 *
 * - getHttpStatus() : code HTTP (0 si la requête n'est jamais partie : DNS, timeout…) ;
 * - getErrorCode()  : code d'erreur de l'API (« invalid_code », « token_expired », « locked »…) ;
 * - getBody()       : réponse JSON décodée (tableau) ou null.
 */
class CerthisException extends \Exception
{
    private $httpStatus;
    private $errorCode;
    private $body;

    public function __construct($message, $httpStatus = 0, $errorCode = null, $body = null, \Throwable $previous = null)
    {
        parent::__construct($message, (int) $httpStatus, $previous);
        $this->httpStatus = (int) $httpStatus;
        $this->errorCode = $errorCode;
        $this->body = $body;
    }

    public function getHttpStatus()
    {
        return $this->httpStatus;
    }

    public function getErrorCode()
    {
        return $this->errorCode;
    }

    public function getBody()
    {
        return $this->body;
    }
}
