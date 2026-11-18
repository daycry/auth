# Token introspection (RFC 7662)

Resource servers that receive a token issued by this library can ask whether
it is still valid with `POST auth/introspect`, the OAuth 2.0 Token
Introspection endpoint ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)).

The feature is **opt-in**. While it is disabled the `introspection` route
group is not registered and the controller answers `404`.

## Configuration

```php
// app/Config/AuthSecurity.php
public array $introspection = [
    'enabled' => true,
    // client id => lowercase hex SHA-256 of the client secret
    'clients' => [
        'orders-api' => 'b6f0…9c1e', // hash('sha256', $secret)
    ],
    // an access token holding this scope may introspect too
    'scope'   => 'tokens.introspect',
];
```

Store only the hash: generate it with
`php -r "echo hash('sha256', 'the-secret'), PHP_EOL;"`.

The route is machine-to-machine: exempt it from the CSRF filter.

```php
// app/Config/Filters.php
public array $globals = [
    'before' => [
        'csrf' => ['except' => ['auth/introspect']],
    ],
];
```

The generated route also gets the `rates:auth` filter like every other auth
route group (`Config\Auth::$routeFilters`).

## Authenticating the caller

One of:

- **HTTP Basic** with a configured client: `Authorization: Basic base64(client_id:client_secret)`
  (both URL-encoded first, RFC 6749 §2.3.1). The secret is hashed with SHA-256
  and compared in constant time; an unknown client costs the same comparison.
- **A personal access token** that lists the scope explicitly:
  `Authorization: Bearer <raw token>`. The `*` wildcard that ordinary user
  tokens carry does **not** grant introspection. Banned owners and tokens past
  `unusedAccessTokenLifetime` are refused.

```php
$token = $serviceUser->generateAccessToken('orders-api', ['tokens.introspect']);
```

A caller that fails authentication receives `401` with
`{"error":"invalid_client"}` and a `WWW-Authenticate: Basic realm="introspection", Bearer realm="introspection"` challenge.

## Request

`application/x-www-form-urlencoded` body:

| Parameter | Required | Description |
|---|---|---|
| `token` | yes | The token to describe (at most 16 384 characters). |
| `token_type_hint` | no | `access_token` or `refresh_token`; other values are ignored. |

A missing `token` returns `400 {"error":"invalid_request"}`.

## Response

Always `application/json` with `Cache-Control: no-store`.

An inactive token — unknown, malformed, expired, revoked, rotated, part of a
revoked refresh-token family, issued before a `token_version` bump, owned by a
banned or deleted user, or (with `dpop.required`) not sender-constrained — is
reported as exactly:

```json
{"active": false}
```

The response never says *why* a token is inactive.

An active token:

```json
{
  "active": true,
  "scope": "orders.read orders.write",
  "sub": "0190f5c4-…-7b1a",
  "exp": 1763481600,
  "iat": 1763478000,
  "token_type": "Bearer",
  "username": "alice",
  "cnf": {"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}
}
```

| Member | Meaning |
|---|---|
| `scope` | Space-separated scopes of a personal access token (absent for JWTs). |
| `sub` | The user's UUID (never the numeric id). |
| `exp` / `iat` | Unix timestamps when known (JWT claims; refresh-token expiry and creation; access-token creation and optional hard expiry). |
| `token_type` | `Bearer` (personal access token or unbound JWT), `DPoP` (JWT bound with [DPoP](30-dpop.md)), `refresh_token`. |
| `username` | Present when the user has one. |
| `cnf.jkt` | JWK SHA-256 thumbprint the token (or refresh-token family) is bound to. The resource server must then require a DPoP proof signed with that key. |

The checks mirror what the library's own authenticators accept:

- **Personal access tokens:** not revoked, not past `unusedAccessTokenLifetime`
  since last use, not past an explicit `expires`, owner exists and is not banned.
- **JWT access tokens:** valid signature and time claims (via the configured
  adapter), current `token_version`, owner not banned, mandatory-MFA assurance
  when the policy requires it, and a `cnf` binding when `dpop.required` is on.
- **JWT refresh tokens:** not revoked (rotation, logout, reuse detection revokes
  the family), not expired, owner not banned.

## Extending

`service('tokenIntrospector')` returns a
`Daycry\Auth\Interfaces\TokenIntrospectorInterface`; the default
`Daycry\Auth\Services\TokenIntrospector` exposes protected hooks per token type
(`introspectAccessToken()`, `introspectJwt()`, `introspectRefreshToken()`,
`active()`). JWT `iat`/`exp` come from adapters implementing the optional
`Daycry\Auth\Interfaces\JWTClaimsAdapterInterface` (the bundled
`DaycryJWTAdapter` does); custom adapters that only implement
`JWTAdapterInterface` keep working without those two members.

The caller check lives in `IntrospectionController::authenticateCaller()`
(protected) if you need, for example, mTLS client authentication.
