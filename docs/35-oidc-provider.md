# OpenID Connect Provider

The library can act as an **OpenID Connect provider (identity provider)** for
other applications: users sign in once on your CodeIgniter application and
"Sign in with <your app>" works in any OIDC relying party (RP).

Scope: the **authorization code flow only** — no implicit, hybrid, password
(ROPC) or device flow. Implemented against OpenID Connect Core 1.0, the OAuth
2.0 Security BCP (RFC 9700), PKCE (RFC 7636), `iss` in authorization responses
(RFC 9207), token revocation (RFC 7009), JWT access tokens (RFC 9068), OIDC
Discovery 1.0 and RP-Initiated Logout 1.0.

The feature is **disabled by default**. While disabled, `auth()->routes()`
registers no `oidc` route and every provider endpoint answers 404.

## Table of Contents

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Endpoints](#endpoints)
- [Clients](#clients)
- [The authorization flow](#the-authorization-flow)
- [Tokens](#tokens)
- [Claims](#claims)
- [Logout](#logout)
- [Connected apps, erasure and export](#connected-apps-erasure-and-export)
- [Security notes](#security-notes)
- [Extending](#extending)

## Quick start

1. Run the migrations (`php spark migrate --all`). Migration
   `2026-11-18-140000` creates the four provider tables.
2. Generate a signing key outside the web root (the private key is never
   printed):

    ```bash
    php spark auth:oidc keys:generate /etc/myapp/oidc-signing.pem
    ```

3. Configure the provider in `app/Config/AuthIdentityProvider.php` (extend
   `Daycry\Auth\Config\AuthIdentityProvider`) or at runtime with `setting()`:

    ```php
    public bool $enabled   = true;
    public string $issuer  = 'https://id.example.com';
    public array $signingKeys = [
        ['kid' => '<printed kid>', 'alg' => 'RS256', 'privateKey' => '/etc/myapp/oidc-signing.pem'],
    ];
    ```

4. Exempt the machine-to-machine endpoints from CSRF in `app/Config/Filters.php`:

    ```php
    public array $globals = [
        'before' => [
            'csrf' => ['except' => ['oauth2/token', 'oauth2/revoke', 'oauth2/userinfo']],
        ],
    ];
    ```

5. Register a relying party (the secret is printed once):

    ```bash
    php spark auth:oidc client:create --name "Billing" --redirect-uris https://billing.example.com/oidc/callback --post-logout-uris https://billing.example.com/ --scopes "openid profile email offline_access"
    ```

6. Point the RP at `https://id.example.com/.well-known/openid-configuration`.

## Configuration

`Config\AuthIdentityProvider` (all properties are read through
`setting('AuthIdentityProvider.<name>')`):

| Property | Default | Meaning |
|---|---|---|
| `$enabled` | `false` | Availability flag. Off: no routes, endpoints 404. |
| `$issuer` | `''` | Issuer identifier: absolute `https` URL, no query, fragment or trailing slash. Must match where the routes are served (normally the base URL). Required when enabled. |
| `$signingKeys` | `[]` | List of `['kid', 'alg', 'privateKey']`. `alg` is `RS256` (RSA ≥ 2048 bits) or `ES256` (P-256). `privateKey` is a PEM string or a PEM file path. The **first** key signs; the others are only published in the JWKS (rotation). Retired keys may be given as public PEM. |
| `$authorizationCodeLifetime` | `60` | Seconds an authorization code is valid (single use). |
| `$accessTokenLifetime` | `600` | Seconds an access token is valid. |
| `$idTokenLifetime` | `600` | Seconds an ID token is valid. |
| `$refreshTokenLifetime` | `30 days` | Sliding lifetime of each refresh token. |
| `$refreshTokenFamilyLifetime` | `90 days` | Absolute lifetime of a grant's refresh-token family; rotation never extends it. |
| `$authorizationRequestLifetime` | `600` | Seconds a pending authorization request survives in the session while the user signs in or consents. |
| `$accessTokenAudience` | `''` | `aud` of access tokens. Empty = the issuer (what userinfo expects). |
| `$scopesSupported` | `openid profile email offline_access` | Scopes the provider understands. Add custom scopes here. |
| `$scopeClaims` | `profile` → `name preferred_username updated_at`, `email` → `email email_verified` | Claims released per scope. |
| `$requirePkceForConfidentialClients` | `true` | PKCE S256 is always required for public clients; this extends it to confidential ones. |
| `$consentRequired` | `true` | Show the consent screen to users of non first-party clients. |

Table names are configurable through `Config\Auth::$tables`
(`oidc_clients`, `oidc_authorization_codes`, `oidc_refresh_tokens`,
`oidc_consents`). Views through `Config\Auth::$views` (`oidc_consent`,
`oidc_error`, `oidc_logout`, `oidc_apps`).

A misconfigured provider (bad issuer, missing or unusable key) **fails
closed**: endpoints answer HTTP 500 `server_error` and a critical log entry
explains the problem. Nothing is ever redirected in that state.

## Endpoints

Route group `oidc` in `Config\Auth::$routes`, registered by `auth()->routes()`
only when enabled. The group gets the configured `$routeFilters` (`rates:auth`
by default).

| Method | Path | Name | Notes |
|---|---|---|---|
| GET | `.well-known/openid-configuration` | `oidc-discovery` | Provider metadata, cacheable (1 h). |
| GET | `oauth2/jwks` | `oidc-jwks` | Public keys only, cacheable (1 h). |
| GET | `oauth2/authorize` | `oidc-authorize` | Authorization endpoint. |
| GET | `oauth2/authorize/resume/{id}` | `oidc-authorize-resume` | Return point after sign-in / MFA. |
| POST | `oauth2/authorize/consent` | `oidc-consent` | Consent form (browser, CSRF). |
| POST | `oauth2/token` | `oidc-token` | **CSRF-exempt.** |
| GET, POST | `oauth2/userinfo` | `oidc-userinfo`, `oidc-userinfo-post` | **CSRF-exempt.** Bearer token. |
| POST | `oauth2/revoke` | `oidc-revoke` | **CSRF-exempt.** RFC 7009. |
| GET | `oauth2/logout` | `oidc-logout` | RP-initiated logout. |
| POST | `oauth2/logout` | `oidc-logout-confirm` | Logout confirmation (browser, CSRF). |
| GET | `account/security/apps` | `oidc-apps` | Connected apps (`auth:session`). |
| POST | `account/security/apps/{clientId}/revoke` | `oidc-apps-revoke` | Remove an app's access (`auth:session`). |

**Rate limiting.** `rates:auth` allows `AuthSecurity::$requestLimit` requests
per client IP and route per `$timeLimit` window (10 per minute by default).
A busy relying party exchanges all its codes from one server address and may
hit that limit on `oauth2/token`: raise `AuthSecurity::$requestLimit`, or set
`$routeFilters['oidc'] = false` and throttle the provider at your proxy.
(A numeric override such as `rates:600,MINUTE` switches to the global
`$limitMethod` bucket, which by default is shared by every client of the URL.)

**CORS.** Browser-based RPs that call `oauth2/token` or `oauth2/userinfo`
directly need CORS headers on those routes; configure them in your application.

## Clients

Clients live in `auth_oidc_clients`: a random `client_id`, a SHA-256 hash of
the secret (or `null` for public clients), exact-match `redirect_uris` and
`post_logout_redirect_uris`, `allowed_scopes`, `first_party` and
`token_endpoint_auth_method` (`client_secret_basic`, `client_secret_post` or
`none` for public clients such as SPAs and native apps).

Redirect URIs must be absolute, without fragment, and use `https` — `http`
is only accepted for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) and
native apps may use a private-use scheme (`com.example.app:/callback`,
RFC 8252). Matching is byte-for-byte.

```bash
php spark auth:oidc client:create --name <name> --redirect-uris <uri,uri> [--post-logout-uris <uri,uri>] \
    [--scopes "openid profile email offline_access"] [--auth-method client_secret_basic|client_secret_post|none] [--first-party]
php spark auth:oidc client:list
php spark auth:oidc client:revoke <client_id>          # also revokes its refresh tokens and consents
php spark auth:oidc client:rotate-secret <client_id>   # prints the new secret once
php spark auth:oidc keys:generate <path> [--alg RS256|ES256]
```

Programmatically: `service('oidcClientRepository')->create(...)` returns
`['client' => OidcClient, 'secret' => ?string]`.

## The authorization flow

`GET oauth2/authorize` validates in this order:

1. `client_id` (known, not revoked) and `redirect_uri` (exactly registered).
   Until both are valid **nothing is redirected**: an error page is rendered.
2. Everything else is reported to the redirect URI as
   `error`, `error_description`, `state` and `iss`:
   `response_type=code` only; `request`/`request_uri` are not supported;
   `scope` must contain `openid` (unknown or client-disallowed scopes are
   ignored); PKCE `code_challenge` with `code_challenge_method=S256` (required
   for public clients, and for confidential clients unless
   `$requirePkceForConfidentialClients` is false; `plain` is always refused);
   `prompt` (`none`, `login`, `consent`); `max_age`; `nonce`; `login_hint`.
   Repeated parameters are refused.

The validated request is stored **server-side in the session under an opaque
id**; only that id travels through the sign-in redirect
(`oauth2/authorize/resume/{id}`). Then:

- not signed in → sign-in page (with `login_hint` pre-filled when it is an
  e-mail), or `login_required` with `prompt=none`; a pending post-login action
  (2FA, activation) is completed first;
- banned user → `access_denied`;
- `prompt=login`, or a last interactive sign-in
  (`Session::AUTHENTICATED_AT_KEY`) older than `max_age` (or unknown, e.g. a
  remember-me session) → the user is signed out and must sign in again
  (`login_required` with `prompt=none`);
- `MfaPolicy`: an account that must enroll is sent to the security page, one
  that must verify is sent to the step-up page and comes back afterwards
  (`interaction_required` with `prompt=none`);
- consent screen (view `oidc_consent`, POST with CSRF) unless the client is
  first-party, consent is disabled, or the user already granted all requested
  scopes (`prompt=consent` always asks; `consent_required` with `prompt=none`);
- success → `redirect_uri?code=…&state=…&iss=…`.

## Tokens

`POST oauth2/token` (`application/x-www-form-urlencoded`) authenticates the
client with **its registered method only** (constant-time comparison; a
second method in the same request is refused) and answers with
`Cache-Control: no-store` and RFC 6749 error bodies (`invalid_client` is HTTP
401 with `WWW-Authenticate`).

- `authorization_code`: the code must belong to the client, be unexpired,
  match the `redirect_uri` and pass PKCE. Codes are **single use**: a second
  exchange fails and revokes the refresh-token family and the access token
  issued by the first one.
- `refresh_token`: rotation on every use. Presenting a rotated token again
  (**reuse**) revokes the whole family. `scope` may only narrow the original
  grant. Tokens are bound to their client.

Responses contain:

- `access_token` — RFC 9068 JWT (`typ: at+jwt`): `iss`, `sub`, `aud`,
  `client_id`, `scope`, `iat`, `exp`, `jti`, `auth_time`, `amr`.
- `id_token` — `iss`, `sub`, `aud` (client id), `iat`, `exp`, `auth_time`,
  `nonce`, `amr`, `at_hash` and the claims of the granted scopes. Refreshes
  issue a new ID token without `nonce`.
- `refresh_token` — only when `offline_access` was granted.

`sub` is the user's UUID. `amr` contains `mfa` when a second factor was
verified in the session; override `OidcController::authenticationMethods()`
to report more methods.

`GET|POST oauth2/userinfo` accepts `Authorization: Bearer` (or an
`access_token` form field on POST, never the query string). The token must
be signed by this provider, typed `at+jwt`, unexpired, not revoked, for the
configured audience, its client active, its user active and not banned, and
(for non first-party clients) the consent still granted. It returns `sub`
plus the claims of the token's scopes; tokens without `openid` get
`insufficient_scope` (403).

`POST oauth2/revoke` (RFC 7009) requires client authentication and always
answers 200 for an authenticated client. A refresh token revokes its whole
family; an access token is denylisted (cache) until it expires.

Refresh tokens are also revoked when the user is banned, changes password
(`User::revokeIssuedTokens()`), removes the app from *Connected apps*, or the
client is revoked. Schedule `php spark auth:purge` to remove expired
codes and refresh token families. Rotated tokens remain available for reuse
detection until their family expires.

The token, revocation and UserInfo routes use `rates:oidc` with
`AuthIdentityProvider::$endpointRequestsPerMinute` (default 120 per route,
HTTP method and client IP or IPv6 /64). `429` responses include `Retry-After`.
The browser authorization and consent routes retain the regular auth limits.
See the [OpenAPI contract](openapi.json) for the endpoint parameters.

## Claims

`service('oidcClaimsResolver')` maps granted scopes to claims through
`$scopeClaims`:

| Claim | Source |
|---|---|
| `preferred_username` | `users.username` |
| `name` | `$user->name` when your user class has one, otherwise omitted |
| `email` | the e-mail identity |
| `email_verified` | `true` only when e-mail activation (`EmailActivator`) is the `register` action and the account is activated — the only proof of address ownership the library records. Otherwise `false`. |
| `updated_at` | `users.updated_at` (epoch seconds) |

Protocol claims (`iss`, `sub`, `aud`, `exp`, `nonce`, …) can never be
overridden by the resolver.

## Logout

`GET oauth2/logout` accepts `id_token_hint`, `client_id`,
`post_logout_redirect_uri` and `state`. The hint's signature must verify (it
may be expired); `post_logout_redirect_uri` must be registered for the client
identified by `client_id` or the hint, otherwise an error page is shown and
nothing is redirected. With a valid hint for the signed-in user the session
ends immediately; without one the user is asked to confirm (view
`oidc_logout`, POST with CSRF), so a third party cannot sign users out.
After logout the user is redirected to the URI with `state`.

## Connected apps, erasure and export

- `account/security/apps` lists the apps the user consented to and lets them
  remove access (consent revoked, refresh tokens revoked).
- `UserAnonymizer` (self-service deletion, `auth:gdpr anonymize`) deletes the
  user's consents, codes and refresh tokens in the same transaction.
- `UserDataExporter` adds a `connected_apps` section (client id, name, scopes,
  date) — no secrets.

## Security notes

- Client secrets, codes and refresh tokens are 256-bit random values stored
  as SHA-256 hashes; client secrets are compared in constant time.
- Codes and refresh tokens are consumed with conditional `UPDATE`s, so
  concurrent replays cannot both succeed.
- Signing uses `Daycry\Auth\Libraries\Jose\Jws` (RS256/ES256 only; no `none`,
  no HMAC). The JWKS never contains private key members.
- Keep private keys out of the web root and version control. To rotate: add
  the new key **first** and keep the old one second until every token signed
  with it has expired (at least `$idTokenLifetime` plus the RPs' JWKS cache
  time), then remove it.
- The issuer must be `https`. Serve every endpoint over TLS.

### Events

| Event | Arguments |
|---|---|
| `oidc-consent-granted` | `User $user, string $clientId, list<string> $scopes` |
| `oidc-consent-revoked` | `User $user, string $clientId` |
| `oidc-tokens-issued` | `User $user, string $clientId, string $grantType` |
| `oidc-code-replayed` | `int $userId, int $clientPk` |
| `oidc-refresh-token-reused` | `int $userId, int $clientPk` |
| `oidc-token-revoked` | `int $userId, string $clientId` |
| `oidc-client-revoked` | `string $clientId` |

Audit entries: `oidc.consent_granted`, `oidc.consent_revoked`,
`oidc.code_replay`, `oidc.refresh_reuse`, `oidc.tokens_revoked`,
`oidc.client_revoked`, `oidc.client_secret_rotated`. No secret or token is
ever included.

## Extending

| Service | Interface | Default |
|---|---|---|
| `oidcProvider` | `OidcProviderInterface` | `Libraries\Oidc\OidcProvider` |
| `oidcClaimsResolver` | `OidcClaimsResolverInterface` | `Libraries\Oidc\OidcClaimsResolver` |
| `oidcClientRepository` | `OidcClientRepositoryInterface` | `Models\OidcClientRepository` |
| `oidcTokenRepository` | `OidcTokenRepositoryInterface` | `Models\OidcTokenRepository` |
| `oidcConsentRepository` | `OidcConsentRepositoryInterface` | `Models\OidcConsentRepository` |

The provider verifies the registered client and redirect URI before parsing the
remaining authorization parameters. Redirectable protocol errors use that URI
and include the request state when valid.

Custom claims: extend `OidcClaimsResolver`, override `claimValue()`, add the
scope and claim names to `$scopesSupported` / `$scopeClaims`, and bind your
class in `app/Config/Services.php`:

```php
public static function oidcClaimsResolver(bool $getShared = true): OidcClaimsResolverInterface
{
    return $getShared ? static::getSharedInstance('oidcClaimsResolver') : new \App\Oidc\ClaimsResolver();
}
```
