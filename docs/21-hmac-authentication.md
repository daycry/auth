# HMAC-SHA256 request signing

The `hmac` authenticator lets machine clients sign every request with a shared
secret instead of sending a bearer token. Unlike a bearer token, an
intercepted request cannot be replayed or altered: the signature covers the
method, path, query, body, a timestamp and a single-use nonce.

It is **opt-in**: the authenticator is registered under the alias `hmac`, but
no route uses it until you add `auth:hmac` (or `hmac` in the chain) yourself.

## Keys

Keys are identities of type `hmac_sha256` (`IdentityType::HMAC_SHA256`):

| Column | Content |
|---|---|
| `secret` | Public key id, `hk_` + 32 hex characters (unique) |
| `secret2` | The shared secret, encrypted with `service('encrypter')` |
| `extra` | Scopes (JSON), same semantics as access tokens |
| `revoked_at` | Soft revocation |
| `last_used_at` | Last use, throttled by `AuthSecurity::$tokenLastUsedThrottle` |

The secret must be recoverable to verify signatures, so it is encrypted (like
the TOTP secret) rather than hashed. Set an encryption key
(`encryption.key` in `.env`) before issuing keys.

```php
$key = $user->generateHmacToken('billing-service', ['orders.read', 'orders.write']);

$key->keyId();     // "hk_9f0c…" — public, sent with each request
$key->raw_secret;  // 64 hex chars — shown ONCE, never stored in clear

$user->hmacTokens();                  // active keys (no secrets)
$user->getHmacToken('hk_9f0c…');      // one active key
$user->revokeHmacToken('hk_9f0c…');   // soft revoke
$user->revokeAllHmacTokens();
```

`php spark auth:tokens revoke -e user@example.com --type=hmac` revokes every key
of a user (`--type=all` includes HMAC keys too).

Events: `hmac-token-created` (`$user`, key without secret material) and
`hmac-token-revoked` (`$user`, key or `null` for "all"). Audit events:
`token.hmac_created`, `token.hmac_revoked`. The repository is the
`service('hmacTokenRepository')` binding
(`Daycry\Auth\Interfaces\HmacTokenRepositoryInterface`).

## Wire format

```http
POST /api/orders?b=2&a=1 HTTP/1.1
Authorization: HMAC-SHA256 hk_9f0c1e2d3c4b5a69788796a5b4c3d2e1:Q2hhbmdlIG1lIHRvIHRoZSByZWFsIHNpZ25hdHVyZSE
X-Auth-Timestamp: 1795000000
X-Auth-Nonce: 3f6e0b1a9c2d4e5f8a7b6c5d
Content-Type: application/json

{"order":42}
```

- `Authorization`: `HMAC-SHA256 <keyId>:<signature>`, where the signature is
  the 32-byte HMAC encoded as **unpadded base64url** (43 characters).
- `X-Auth-Timestamp`: Unix time in seconds. Refused when it differs from the
  server clock by more than `AuthSecurity::$hmacTimestampTolerance` (default
  `300`).
- `X-Auth-Nonce`: 16–128 characters from `A-Z a-z 0-9 . _ ~ -`, unique per
  request. A nonce already accepted for the same key inside the window is
  refused.

### Canonical string

```
METHOD + "\n" + TARGET + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + hex(sha256(BODY))
```

- `METHOD`: upper-case HTTP method.
- `TARGET`: the request path as sent (before any rewriting), with every path
  segment percent-decoded and re-encoded per RFC 3986 (`rawurlencode`). An
  empty path is `/`. When the request has a query string, append `?` and the
  `name=value` pairs: decode and re-encode each name and value the same way
  (`+` is **not** a space; it becomes `%2B`), sort by name, then by value
  (byte order), and join them with `&`. Empty pairs are dropped.
- `TIMESTAMP` / `NONCE`: exactly the header values.
- `BODY`: the raw request body bytes (empty string when there is none),
  hashed with SHA-256 and written as lower-case hex.

`signature = base64url(HMAC-SHA256(key = secret, message = canonical))`. The
key is the secret string exactly as issued (its 64 ASCII characters).
`HmacSha256::canonicalRequest()` and `HmacSha256::canonicalTarget()` are the
reference implementation.

### PHP client

```php
function hmacHeaders(string $keyId, string $secret, string $method, string $target, string $body = ''): array
{
    $timestamp = (string) time();
    $nonce     = bin2hex(random_bytes(16));

    // Canonical target: re-encode segments, sort the query.
    [$path, $query] = array_pad(explode('?', $target, 2), 2, '');
    $path = implode('/', array_map(fn ($s) => rawurlencode(rawurldecode($s)), explode('/', $path ?: '/')));
    $pairs = [];
    foreach (array_filter(explode('&', $query), 'strlen') as $pair) {
        [$n, $v] = array_pad(explode('=', $pair, 2), 2, '');
        $pairs[] = [rawurlencode(rawurldecode($n)), rawurlencode(rawurldecode($v))];
    }
    usort($pairs, fn ($a, $b) => $a <=> $b);
    $canonicalTarget = $path . ($pairs ? '?' . implode('&', array_map(fn ($p) => $p[0] . '=' . $p[1], $pairs)) : '');

    $canonical = strtoupper($method) . "\n" . $canonicalTarget . "\n" . $timestamp . "\n" . $nonce . "\n" . hash('sha256', $body);
    $signature = rtrim(strtr(base64_encode(hash_hmac('sha256', $canonical, $secret, true)), '+/', '-_'), '=');

    return [
        'Authorization'    => "HMAC-SHA256 {$keyId}:{$signature}",
        'X-Auth-Timestamp' => $timestamp,
        'X-Auth-Nonce'     => $nonce,
    ];
}
```

When the client itself runs this library, call
`Daycry\Auth\Authentication\Authenticators\HmacSha256::canonicalRequest()`
instead of re-implementing the canonical form.

### curl + openssl

```bash
KEY_ID="hk_9f0c1e2d3c4b5a69788796a5b4c3d2e1"
SECRET="…64 hex characters…"
BODY='{"order":42}'
TS=$(date +%s)
NONCE=$(openssl rand -hex 16)
TARGET='/api/orders?a=1&b=2'   # already canonical: sorted, unreserved characters only

CANONICAL=$(printf 'POST\n%s\n%s\n%s\n%s' "$TARGET" "$TS" "$NONCE" \
  "$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | sed 's/^.* //')")
SIG=$(printf '%s' "$CANONICAL" | openssl dgst -sha256 -hmac "$SECRET" -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '=')

curl -X POST "https://api.example.com$TARGET" \
  -H "Authorization: HMAC-SHA256 $KEY_ID:$SIG" \
  -H "X-Auth-Timestamp: $TS" -H "X-Auth-Nonce: $NONCE" \
  -H 'Content-Type: application/json' --data-raw "$BODY"
```

## Protecting routes

```php
// Only HMAC-signed requests:
$routes->group('api', ['filter' => 'auth:hmac'], static function ($routes) {
    $routes->post('orders', 'Api\Orders::create');
});

// Scopes (shared with access tokens): every listed scope must be granted.
$routes->get('api/orders', 'Api\Orders::index', ['filter' => ['auth:hmac', 'token-scope:orders.read']]);
```

In code, `auth('hmac')->user()->hmacTokenCan('orders.read')` checks the key
that signed the current request; `currentHmacToken()` returns it.
`token-scope` accepts either an access token or the HMAC key.

To accept HMAC alongside other methods, add it to the chain:

```php
// app/Config/Auth.php
public array $authenticationChain = ['session', 'access_token', 'jwt', 'hmac'];
```

If your application already overrides `$authenticators` /
`$authenticatorHeader`, add `'hmac' => HmacSha256::class` and
`'hmac' => 'Authorization'` to them.

Signed API routes are machine-to-machine: when the CSRF filter runs globally on
POST, exclude them, for example in `app/Config/Filters.php`:
`'csrf' => ['except' => ['api/*']]`. HMAC replaces CSRF there because a browser
cannot produce a valid signature.

## Security properties

- Constant-time comparison (`hash_equals`) of the raw signature.
- The nonce is recorded only after the signature verified, so unsigned junk
  cannot burn legitimate nonces. Nonces live in `service('cache')` for twice
  the tolerance. If the cache does not persist values (e.g. the `dummy`
  handler) every HMAC request is **refused** and a critical log entry is
  written: replay protection fails closed. Use a shared cache (Redis,
  Memcached, database) when several application servers verify requests; the
  check-then-store is not atomic, so two identical requests racing within
  milliseconds on different servers could both pass.
- Bodies larger than `AuthSecurity::$hmacMaxBodySize` (default 1 MiB) are
  refused before hashing.
- Banned users, revoked keys, unknown keys, deleted users and keys unused for
  longer than `AuthSecurity::$unusedAccessTokenLifetime` fail. Every signature
  failure returns the same message (`AuthFactors.hmacInvalidSignature`).
- The login log stores `sha256(keyId)`, never the signature or secret.

## Rotating the encryption key

Secrets are encrypted with the application key. To rotate it without
re-issuing keys (CodeIgniter 4.5+):

1. Put the old key in `Config\Encryption::$previousKeys`
   (`encryption.previousKeys` in `.env`) and the new one in `$key`.
2. Run, once: `service('hmacTokenRepository')->reencryptSecrets();` — it
   decrypts each active secret (falling back to the previous keys) and stores
   it encrypted with the new key.
3. Remove the old key from `$previousKeys`.

Without step 1 the old secrets cannot be decrypted and every request signed
with them is refused (logged as an error); issue new keys in that case. To
rotate a client's *secret*, generate a new key, deploy it to the client, then
revoke the old one.

## Configuration

| `AuthSecurity` property | Default | Meaning |
|---|---|---|
| `$hmacTimestampTolerance` | `300` | Allowed clock skew (s); nonce window is twice this |
| `$hmacMaxBodySize` | `1048576` | Largest body (bytes) accepted |
| `$tokenLastUsedThrottle` | `60` | Minimum seconds between `last_used_at` writes |
| `$unusedAccessTokenLifetime` | `YEAR` | Keys idle for longer are refused |
