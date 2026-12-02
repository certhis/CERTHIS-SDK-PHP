# Certhis PHP SDK

PHP SDK for the Certhis API.

**Version 2.0 targets the web2 API.** Since 22 November 2026 the API no longer accepts wallet signatures (`GET /sign` + `personal_sign` + `GET /check`). Callers now authenticate with a **Bearer token**, obtained by email code (OTP), Google, or a server-to-server service key.

## Requirements

- PHP 7.4 or higher, with the `curl` and `json` extensions
- Composer

```bash
composer require "certhis/sdk:^2.0"
```

## Quick start: user login by email code

```php
require 'vendor/autoload.php';

use Certhis\Sdk\Certhis;
use Certhis\Sdk\CerthisException;

$certhis = new Certhis('https://api.certhis.io', null, [
    // reload tokens saved earlier (session, database…)
    'access_token'  => $_SESSION['certhis']['access_token'] ?? null,
    'refresh_token' => $_SESSION['certhis']['refresh_token'] ?? null,
    // called on every new token (login, refresh) and with null on logout / revoked session
    'on_tokens'     => function ($tokens) { $_SESSION['certhis'] = $tokens; },
]);

// 1. send a 6-digit code by email
$certhis->auth()->otpStart('customer@example.com');

// 2. verify the code typed by the user → tokens are stored in $certhis
try {
    $login = $certhis->auth()->otpVerify('customer@example.com', $codeFromForm);
    // $login['user'] = ['id' => …, 'address' => '0x…', 'email' => …]
} catch (CerthisException $e) {
    // $e->getErrorCode(): invalid_code, locked, rate_limited, account_locked…
}

// 3. call the API
$me = $certhis->auth()->me();   // id, address, email, collections… (replaces /check and /user?wallet)
```

The access token lasts 24 h. The SDK refreshes it **automatically**: shortly before it expires, and again if the API answers `401 token_expired`, in which case the request is replayed once. The refresh token **rotates**: always save the new tokens through `on_tokens`.

## Calling signed routes

Routes that used to take `wallet` + `sign_message` (collection, user, label, crm…) now read the identity from the Bearer token. Send `sign_message=bearer` and the token holder's address:

```php
$params = $certhis->bearerParams(['index' => 123]);
// ['wallet' => '0x…', 'sign_message' => 'bearer', 'index' => 123]
$res = $certhis->client()->get('/some/route', $params);
$res = $certhis->client()->post('/some/route', $body, $params);
```

`client()->get/post/delete()` return the decoded JSON as an array. An HTTP status of 400 or more throws a `CerthisException` with `getHttpStatus()`, `getErrorCode()` and `getBody()`. A network failure throws with HTTP status `0` and error code `network_error`.

The `api_key` (2nd constructor argument) and the `api_secret` option are still sent as headers for the integration routes (`/mint`, `/provider_access`, `/dynamic`).

## Server to server (service token)

For a backend acting on behalf of a fixed account, use a key declared in `AUTH_SERVICE_ACCOUNTS` on the API side. The SDK fetches the token itself and gets a new one when it expires (there is no refresh token):

```php
$certhis = new Certhis('https://api.certhis.io', null, [
    'service_key'     => getenv('CERTHIS_SERVICE_KEY'),
    'service_user_id' => 123, // optional if the key allows a single account
]);
$me = $certhis->auth()->me();
```

To check a token sent by a front end (key from `AUTH_INTROSPECT_KEYS`):

```php
$info = $certhis->auth()->introspect(getenv('CERTHIS_INTROSPECT_KEY'), $tokenFromFront);
// ['active' => true, 'sub' => '42', 'addr' => '0x…', 'sid' => …, 'exp' => …]
```

## Google login

```php
$pkce = \Certhis\Sdk\Auth::pkce();
$_SESSION['pkce'] = $pkce['verifier'];
header('Location: ' . $certhis->auth()->googleUrl('https://your-site.example/auth/return', $pkce['challenge']));
```

The `return_to` host must be allowed on the API side (`AUTH_RETURN_TO_HOSTS`). Google sends the user back with `#auth_code=…` in the URL **fragment**, which the PHP server never receives. A few lines of JavaScript on the return page must read it and post it to your server, which then calls:

```php
$certhis->auth()->exchange($codeFromPage, $_SESSION['pkce']); // single-use code, valid for 60 s
```

## Other methods

| Method | Purpose |
|---|---|
| `auth()->refresh()` | force a token refresh |
| `auth()->logout()` | revoke the current session (local tokens are forgotten even if the call fails) |
| `auth()->logoutAll()` | revoke every session of the account |
| `auth()->sessions()` / `revokeSession($id)` | list or revoke sessions |
| `getTokens()` / `setTokens($t)` / `forgetTokens()` | read, load or clear tokens manually |
| `getAddress()` | address of the token holder (opaque identifier used as `wallet`) |

## Logs

Every API call is logged through `error_log()` from the `info` level (`[certhis-sdk] …`). Tokens, keys, codes and signatures are always masked (`abcd…(32)`), and emails are logged as a short hash.

```php
new Certhis($api, null, [
    'log_level' => 'debug',                                   // debug | info | warning | error
    'logger'    => function ($level, $message, array $ctx) { /* your logger */ },
    // 'logger' => false,                                     // silence
]);
```

## Migrating from 1.x

| 1.x | 2.0 |
|---|---|
| `Web3Helper` + `Sign::get()` + `signMessage()` + `Sign::check($wallet, $sig)` | `auth()->otpStart()` + `auth()->otpVerify()` (or `serviceToken`) |
| `sign_message=<signature>` on signed routes | `bearerParams()` (`sign_message=bearer`) + Bearer header, sent automatically |
| `Sign::check()` returned the error message as a string on failure | returns `false` |
| `curl` class | `Certhis::client()` (`curl` is kept but deprecated) |

`Sign::check()` with no signature now checks the current Bearer token. `Sign::get()`, `Web3Helper` and signature-based `Sign::check()` are kept for compatibility but the API rejects wallet signatures.

## Tests

```bash
composer test   # php test/web2.php: runs against a local mock of the API, no network
```
