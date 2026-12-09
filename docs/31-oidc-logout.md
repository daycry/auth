# OpenID Connect logout (OAuth client)

When users sign in through an OpenID Connect provider ([OAuth](09-oauth.md)),
two logout flows keep the provider and this application in step:

- **Back-channel logout** ([OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)):
  the provider calls this application server-to-server with a signed
  *logout token*; the matching local sessions end on their next request.
- **RP-initiated logout** ([OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)):
  signing out of this application also redirects the browser to the provider's
  end-session endpoint.

Both are **opt-in per provider**. Without the options below nothing changes:
no session marker, no database row, no extra route.

## Configuration

```php
// app/Config/AuthOAuth.php
public array $providers = [
    'idp' => [
        'clientId'                => '…',
        'clientSecret'            => '…',
        'redirectUri'             => 'https://app.example/oauth/callback/idp',
        'urlAuthorize'            => 'https://idp.example/authorize',
        'urlAccessToken'          => 'https://idp.example/token',
        'urlResourceOwnerDetails' => 'https://idp.example/userinfo',
        'issuer'                  => 'https://idp.example',
        'oidc'                    => true,   // validated ID token: needed for sid

        // Back-channel logout
        'backchannelLogout'     => true,
        'jwksUri'               => 'https://idp.example/.well-known/jwks.json',
        // 'logoutTokenAlgorithms' => ['RS256'], // default: all asymmetric JWS algs
        // 'logoutTokenMaxAge'     => 300,       // seconds an iat may be old

        // RP-initiated logout
        'endSessionEndpoint'    => 'https://idp.example/logout',
        'postLogoutRedirectUri' => 'https://app.example/goodbye',
    ],
];
```

Run the migrations: `2026-11-18-120100` creates `auth_oidc_sessions`
(`Config\Auth::$tables['oidc_sessions']`).

Register the back-channel URL at the provider:
`https://app.example/oauth/backchannel-logout/idp` (the last segment is the
provider alias). The route group `oauth-backchannel` is only registered when at
least one provider enables `backchannelLogout`, and the controller answers
`404` for a provider that does not.

The provider calls it without a browser session or CSRF token, so exempt it
from the CSRF filter:

```php
// app/Config/Filters.php
public array $globals = [
    'before' => [
        'csrf' => ['except' => ['oauth/backchannel-logout/*']],
    ],
];
```

## What happens at login

After a successful OAuth callback for such a provider (not when *linking* a
provider to an already signed-in account):

- with `backchannelLogout`, a row is stored in `auth_oidc_sessions`: user,
  provider, `sub`, `sid` (only from a **validated** ID token, i.e. `oidc` on),
  the SHA-256 of a random key kept in the browser session, and the device
  session uuid when device-session tracking is on;
- with `endSessionEndpoint`, the raw ID token is kept in the server-side
  session for `id_token_hint`.

The browser session refers to its row by that random key, not by the PHP
session id, so the binding survives CodeIgniter's periodic session-id
regeneration. Recording is fail-closed: if the row cannot be written, the
fresh login is undone and the callback fails.

## Back-channel logout endpoint

`POST oauth/backchannel-logout/<provider>`,
`application/x-www-form-urlencoded`, parameter `logout_token`.

The token is validated as required by §2.6:

1. compact JWS, `typ` absent, `JWT` or `logout+jwt`; signature verified with the
   provider keys (`service('jwksProvider')`, `jwksUri`, refreshed once on an
   unknown `kid`) and an asymmetric algorithm only;
2. `iss` equals the provider `issuer`; `aud` contains `clientId`;
3. `iat` present and not older than `logoutTokenMaxAge` (+60 s leeway), not in
   the future; `exp`, when present, not passed;
4. `events` is an object containing `http://schemas.openid.net/event/backchannel-logout`;
5. `sub` and/or `sid` present; **no** `nonce`;
6. `jti` present and never seen before (cached in `service('cache')` for the
   acceptance window — use a shared cache on multiple nodes).

| Result | Response |
|---|---|
| Valid token (even if no session matched) | `200`, empty body |
| Missing or invalid token | `400 {"error":"invalid_request"}` |
| Provider without `backchannelLogout` | `404 {"error":"not_found"}` |
| Valid token but the sessions could not be ended | `501 {"error":"logout_failed"}` |

All responses carry `Cache-Control: no-store`. The reason a token was refused
is logged (`notice`), never returned.

### Which sessions end

- **`sid` present:** the provider sessions with that `sid` (and `sub`, when also
  present) are marked `logged_out_at`, together with their device sessions.
- **Only `sub`:** every session of that end-user ends: all provider sessions of
  that `sub`, **every tracked device session** of the linked local user (the
  user owning the `oauth_<provider>` identity with that `sub`) and **all their
  remember-me tokens** (a remember-me cookie could otherwise sign the browser
  straight back in).

The event `oidc-backchannel-logout` (`User $user, string $provider, bool $bySid`)
fires per affected user.

### How a terminated session is signed out

On every request the session authenticator checks, for sessions that carry a
provider marker, that the row is still active (one indexed lookup); a missing
or ended row (or a lookup error — fail closed) signs the session out. The same
request also checks the device session (when `trackDeviceSessions` is on).

Device sessions are now bound to the browser session by their **uuid** as well
(`auth_device_session` session key). Previously only the PHP session id was
compared, so after CodeIgniter regenerated the id (`Session::$timeToUpdate`,
5 minutes by default) a remotely revoked device session was no longer
detected; revocation now holds for the whole session lifetime. Rows created
before this change keep the old session-id comparison until the next login.

Sessions that were neither created through the provider nor tracked as device
sessions (for example a password login with `trackDeviceSessions = false`)
cannot be ended remotely; enable device-session tracking if a `sub`-only
logout must reach them.

## RP-initiated logout

`GET logout` (`LoginController::logoutAction`) still signs the user out
locally. When the session came from a provider with `endSessionEndpoint`
(`https` only), it then redirects to:

```
https://idp.example/logout?id_token_hint=…&client_id=…&post_logout_redirect_uri=…&state=…
```

`state` is 32 random hex characters, also stored in the new session as
`oidc_logout_state` so your post-logout page can compare it. JSON clients get
the same URL in the `redirect` member. The provider session row is closed
locally first.

## Retention

`php spark auth:purge` deletes provider-session rows that ended more than
`--days` (default 30) days ago. It also deletes older active rows once their
age exceeds the configured absolute authentication session timeout. With
no absolute timeout, active rows are retained so the provider can still
end their sessions.

## Extending

`service('oidcLogoutManager')` returns a
`Daycry\Auth\Interfaces\OidcLogoutManagerInterface`. The default
`Daycry\Auth\Libraries\Oauth\OidcLogoutManager` exposes protected hooks for the
provider configuration, the `jti` replay cache (`consumeJti()`) and storage.
`OauthManager::registerProviderSession()` and
`Session::isProviderSessionActive()` are protected override points. Tests can
swap `service('jwksProvider')` for an in-memory `JwksProviderInterface`.
