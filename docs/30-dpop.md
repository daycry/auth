# DPoP sender-constrained JWTs (RFC 9449)

DPoP (*Demonstrating Proof of Possession*,
[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) binds the JWT access
token and the refresh-token family issued by `auth/jwt/login` to a key pair
held by the client. A stolen token is useless without the private key: every
request must carry a fresh, signed *proof* (the `DPoP` header).

The feature is **opt-in**. With `enabled = false` the `DPoP` header is ignored
and tokens are issued exactly as before.

## Configuration

```php
// app/Config/AuthSecurity.php
public array $dpop = [
    'enabled'       => true,
    'required'      => false,              // true: refuse unbound tokens everywhere
    'algorithms'    => ['ES256', 'RS256'], // proof algorithms (asymmetric only)
    'proofLifetime' => 300,                // accepted iat window (s) and jti cache TTL
    'nonce'         => false,              // true: require a server DPoP-Nonce
];
```

| Key | Effect |
|---|---|
| `enabled` | Validate a `DPoP` header at `auth/jwt/login` and `auth/jwt/refresh` and bind the issued tokens to its key. Requests without the header still receive ordinary Bearer tokens. |
| `required` | Token requests without a proof fail with `invalid_dpop_proof`, and the JWT authenticator rejects unbound access tokens (`WWW-Authenticate: DPoP error="invalid_token"`). |
| `algorithms` | Subset of `ES256 ES384 ES512 RS256 RS384 RS512` (RSA keys ≥ 2048 bits). `none` and HMAC are never accepted. |
| `proofLifetime` | A proof's `iat` must be at most this many seconds old (and at most 60 s in the future). Proof `jti` values are remembered for the window. |
| `nonce` | Stateless server nonces (HMAC of the time window, key derived from `Encryption::$key`), valid for the current and the previous window. |

The `jti` replay cache uses `service('cache')`. Use a cache shared by all
application servers (Redis, Memcached, database) in a multi-node deployment;
the file cache only protects one node.

## Obtaining bound tokens

The client generates a key pair once (for example with WebCrypto, ES256) and
sends a proof with the token request:

```http
POST /auth/jwt/login HTTP/1.1
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7…
Content-Type: application/x-www-form-urlencoded

email=alice%40example.com&password=…
```

Proof header: `{"typ":"dpop+jwt","alg":"ES256","jwk":{<public key>}}`.
Proof claims: `jti` (unique), `htm` (`POST`), `htu` (the request URL without
query and fragment), `iat` and — when the server requires it — `nonce`.

The response carries `"token_type": "DPoP"`; the access token's payload gains
`cnf: {jkt: <RFC 7638 thumbprint of the proof key>}` and the refresh token is
stored with the same thumbprint.

```json
{"access_token": "…", "refresh_token": "…", "user_id": 42, "token_type": "DPoP"}
```

### Refresh

`auth/jwt/refresh` must present a proof signed by **the same key** whenever the
refresh token is bound — even if DPoP was disabled after the token was issued.
A missing proof or a proof from another key returns `400 invalid_dpop_proof`
and does **not** consume the refresh token. The binding is copied to the
rotated token, so it covers the whole family. An unbound refresh token
presented together with a valid proof is upgraded: the rotated token and the
new access token are bound to that key.

### Errors at the token endpoint

`400` with `Cache-Control: no-store`:

```json
{"error": "invalid_dpop_proof", "message": "The access token is invalid."}
{"error": "use_dpop_nonce", "message": "The access token is invalid."}
```

`use_dpop_nonce` also returns a `DPoP-Nonce` header; repeat the request with a
new proof whose `nonce` claim carries that value.

## Calling a protected resource

```http
GET /api/orders HTTP/1.1
Authorization: DPoP eyJ0eXAiOiJKV1Qi…
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs…
```

The resource proof additionally carries `ath`: base64url(SHA-256(access token)).
The `jwt` authenticator (filters `auth:jwt`, `chain`) then requires:

- the `DPoP` authorization scheme for a token with `cnf.jkt` — the same token
  presented as `Bearer` is rejected;
- a valid proof for this method and URL, signed by the key whose thumbprint is
  `cnf.jkt`, with a matching `ath` and an unused `jti`;
- for an unbound token, the `Bearer` scheme (`DPoP` with an unbound token is
  rejected) and, when `required` is on, no unbound tokens at all.

Failures return `401` with a challenge such as
`WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256 RS256"`
(`invalid_token` for a scheme/binding mismatch, `use_dpop_nonce` plus a
`DPoP-Nonce` header when a nonce is needed). Bound tokens are checked even when
DPoP is disabled afterwards, so they can never fall back to Bearer use.

## URL matching (`htu`)

Both the proof's `htu` and the server's view of the request URL are normalised:
scheme and host lower-cased, default ports removed, query and fragment
dropped, an empty path becomes `/`. The server URL comes from the current
request (`Config\App::$baseURL`, `$allowedHostnames`, proxy settings). Behind a
TLS-terminating proxy, configure `Config\App::$proxyIPs` so the request is seen
as `https`, otherwise every proof fails on `htu`.

## Introspection

[Token introspection](29-token-introspection.md) reports a bound JWT with
`"token_type": "DPoP"` and `"cnf": {"jkt": "…"}`, and a bound refresh token with
the same `cnf`, so a resource server can enforce the binding itself.

## Extending

- `service('dpopProofValidator')` returns a
  `Daycry\Auth\Interfaces\DpopProofValidatorInterface`; the default
  `Daycry\Auth\Libraries\Dpop\DpopProofValidator` has protected hooks for the
  nonce (`nonceFor()`, `isValidNonce()`) and the replay cache (`consumeJti()`).
- Refresh-token binding requires the `jwtTokenRepository` to implement
  `Daycry\Auth\Interfaces\SenderConstrainedRefreshTokenInterface` (the bundled
  `JwtTokenRepository` does). With a repository that does not, issuing a bound
  token fails closed instead of silently returning an unbound refresh token.
- `JWT::checkSenderConstraint()` and `JwtController::resolveDpopKey()` are
  protected override points.
