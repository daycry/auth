<?php

declare(strict_types=1);

/**
 * This file is part of Daycry Auth.
 *
 * (c) Daycry <daycry9@proton.me>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Daycry\Auth\Authentication\Authenticators;

use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\Request;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\HmacToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\AuthenticationException;
use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Exceptions\SecurityException;
use Daycry\Auth\Interfaces\AuthenticatorInterface;
use Daycry\Auth\Interfaces\HmacTokenRepositoryInterface;
use Daycry\Auth\Interfaces\UserProviderInterface;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Models\LoginModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Result;
use Throwable;

/**
 * HMAC-SHA256 request signing (authenticator alias `hmac`).
 *
 * Request headers:
 *
 *     Authorization: HMAC-SHA256 <keyId>:<base64url(signature)>
 *     X-Auth-Timestamp: <unix seconds>
 *     X-Auth-Nonce: <16..128 chars of [A-Za-z0-9._~-]>
 *
 * signature = HMAC-SHA256(sharedSecret, canonical), where canonical is
 *
 *     METHOD "\n" PATH[?SORTED_QUERY] "\n" TIMESTAMP "\n" NONCE "\n" hex(sha256(body))
 *
 * (see {@see self::canonicalRequest()} and docs/21-hmac-authentication.md).
 * Requests outside `AuthSecurity::$hmacTimestampTolerance` or reusing a
 * nonce of the same key inside the window are refused (cache-backed; fails
 * closed when the cache does not persist values).
 */
class HmacSha256 extends StatelessAuthenticator implements AuthenticatorInterface
{
    public const ID_TYPE_HMAC = 'hmac';

    /**
     * Scheme of the `Authorization` header.
     */
    public const SCHEME = 'HMAC-SHA256';

    public const TIMESTAMP_HEADER = 'X-Auth-Timestamp';
    public const NONCE_HEADER     = 'X-Auth-Nonce';

    /**
     * Cache key prefix of the replay (nonce) store.
     */
    protected const NONCE_CACHE_PREFIX = 'auth_hmac_nonce_';

    private ?HmacTokenRepositoryInterface $hmacTokenRepository = null;

    public function __construct(
        UserProviderInterface $provider,
        Request $request,
        UserIdentityModel $userIdentityModel,
        LoginModel $loginModel,
    ) {
        $this->method = self::ID_TYPE_HMAC;

        parent::__construct($provider, $request, $userIdentityModel, $loginModel);
    }

    /**
     * The key repository: `service('hmacTokenRepository')`.
     */
    protected function tokenRepository(): HmacTokenRepositoryInterface
    {
        return $this->hmacTokenRepository ??= service('hmacTokenRepository');
    }

    /**
     * Authenticates the current request (its `Authorization` header when
     * $credentials carry no `token`).
     *
     * @throws AuthenticationException
     */
    public function attempt(array $credentials = []): Result
    {
        return $this->checkLogin($this->resolveTokenCredentials($credentials));
    }

    /**
     * Verifies the request signature. `$credentials['token']` is the full
     * `Authorization` header value; method, path, query, body, timestamp and
     * nonce always come from the current request.
     */
    public function check(array $credentials = []): Result
    {
        $header = (string) ($credentials['token'] ?? '');

        if ($header === '') {
            return $this->noTokenResult();
        }

        $parsed = $this->parseAuthorization($header);

        if ($parsed === null) {
            return $this->fail();
        }

        [$keyId, $signature] = $parsed;

        $timestamp = trim($this->request->getHeaderLine(self::TIMESTAMP_HEADER));
        $nonce     = trim($this->request->getHeaderLine(self::NONCE_HEADER));

        if (! $this->timestampIsFresh($timestamp) || preg_match('/\A[A-Za-z0-9._~-]{16,128}\z/', $nonce) !== 1) {
            return $this->fail();
        }

        $body = $this->readBody();

        if ($body === null) {
            return $this->fail();
        }

        $token = $this->tokenRepository()->findActiveByKeyId($keyId);

        if (! $token instanceof HmacToken) {
            return $this->fail();
        }

        try {
            $secret = $this->tokenRepository()->decryptSecret($token);
        } catch (SecurityException $e) {
            log_message('error', 'HMAC key {keyId} cannot be decrypted: {message}', [
                'keyId'   => $keyId,
                'message' => $e->getMessage(),
            ]);

            return $this->fail();
        }

        $expected = hash_hmac(
            'sha256',
            self::canonicalRequest($this->request->getMethod(), $this->requestTarget(), $timestamp, $nonce, $body),
            $secret,
            true,
        );

        if (! hash_equals($expected, $signature)) {
            return $this->fail();
        }

        // Only a correctly signed request may consume its nonce.
        if (! $this->consumeNonce($keyId, $nonce)) {
            return $this->fail();
        }

        if ($this->isUnused($token)) {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.oldToken'),
            ]);
        }

        $this->tokenRepository()->touch($token);

        $user = $token->user();

        if (! $user instanceof User) {
            return $this->fail();
        }

        $user->setHmacToken($token);

        return new Result([
            'success'   => true,
            'extraInfo' => $user,
        ]);
    }

    /**
     * Builds the canonical string that is signed:
     * `METHOD\nTARGET\nTIMESTAMP\nNONCE\nhex(sha256(body))`, where METHOD is
     * upper-case and TARGET is {@see self::canonicalTarget()}.
     */
    public static function canonicalRequest(string $method, string $target, string $timestamp, string $nonce, string $body): string
    {
        return strtoupper($method) . "\n"
            . self::canonicalTarget($target) . "\n"
            . $timestamp . "\n"
            . $nonce . "\n"
            . hash('sha256', $body);
    }

    /**
     * Canonical request target: the path with every segment percent-decoded
     * and re-encoded per RFC 3986 (`rawurlencode`), then — when a query is
     * present — `?` and the `name=value` pairs, each part decoded/re-encoded
     * the same way (`+` is not a space), sorted by name then value, joined
     * with `&`. An empty path is `/`.
     */
    public static function canonicalTarget(string $target): string
    {
        $parts = explode('?', $target, 2);
        $path  = $parts[0] === '' ? '/' : $parts[0];

        $path = implode('/', array_map(
            static fn (string $segment): string => rawurlencode(rawurldecode($segment)),
            explode('/', $path),
        ));

        $query = $parts[1] ?? '';

        if ($query === '') {
            return $path;
        }

        $pairs = [];

        foreach (explode('&', $query) as $pair) {
            if ($pair === '') {
                continue;
            }

            [$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
            $pairs[]        = [rawurlencode(rawurldecode($name)), rawurlencode(rawurldecode($value))];
        }

        usort($pairs, static fn (array $a, array $b): int => [$a[0], $a[1]] <=> [$b[0], $b[1]]);

        if ($pairs === []) {
            return $path;
        }

        return $path . '?' . implode('&', array_map(static fn (array $p): string => $p[0] . '=' . $p[1], $pairs));
    }

    /**
     * The failed Result for a request without an HMAC `Authorization` header
     * (works even when `Auth::$authenticatorHeader` has no `hmac` entry).
     */
    protected function noTokenResult(): Result
    {
        return new Result([
            'success' => false,
            'reason'  => lang('Auth.noToken', [$this->headerName()]),
        ]);
    }

    /**
     * The header carrying the signature (`Auth::$authenticatorHeader['hmac']`,
     * `Authorization` by default).
     */
    protected function headerName(): string
    {
        $headers = (array) service('settings')->get('Auth.authenticatorHeader');

        return is_string($headers[$this->method] ?? null) && $headers[$this->method] !== '' ? $headers[$this->method] : 'Authorization';
    }

    /**
     * Returns the full `Authorization` header when it uses the HMAC-SHA256
     * scheme, '' otherwise.
     */
    protected function getTokenFromRequest(): string
    {
        $header = trim($this->request->getHeaderLine($this->headerName()));

        return str_starts_with(strtolower($header), strtolower(self::SCHEME . ' ')) ? $header : '';
    }

    /**
     * Logs a fingerprint of the key id (never the signature or secret).
     */
    public function getLogCredentials(array $credentials): mixed
    {
        $this->authType = $this->method;

        $parsed = $this->parseAuthorization((string) ($credentials['token'] ?? ''));

        if ($parsed === null) {
            return '';
        }

        return hash('sha256', $parsed[0]);
    }

    /**
     * Logs a user in based on their ID (no key bound to the request).
     *
     * @param int|string $userId
     *
     * @throws AuthenticationException
     */
    public function loginById($userId): void
    {
        $user = $this->provider->findById($userId);

        if (! $user instanceof User) {
            throw AuthenticationException::forInvalidUser();
        }

        $this->login($user);
    }

    /**
     * Splits `HMAC-SHA256 <keyId>:<base64url signature>` into the key id and
     * the raw 32-byte signature; null when malformed.
     *
     * @return array{0: string, 1: string}|null
     */
    protected function parseAuthorization(string $header): ?array
    {
        if (preg_match('/\A' . self::SCHEME . ' +(hk_[0-9a-f]{32}):([A-Za-z0-9_-]{43})\z/i', trim($header), $m) !== 1) {
            return null;
        }

        try {
            $signature = Base64Url::decode($m[2]);
        } catch (JoseException) {
            return null;
        }

        return strlen($signature) === 32 ? [strtolower($m[1]), $signature] : null;
    }

    /**
     * Whether the timestamp is an integer inside the allowed clock skew.
     */
    protected function timestampIsFresh(string $timestamp): bool
    {
        if (preg_match('/\A[0-9]{1,12}\z/', $timestamp) !== 1) {
            return false;
        }

        $tolerance = max(1, (int) (setting('AuthSecurity.hmacTimestampTolerance') ?? 300));

        return abs(Time::now()->getTimestamp() - (int) $timestamp) <= $tolerance;
    }

    /**
     * The request body, or null when it exceeds `AuthSecurity::$hmacMaxBodySize`.
     */
    protected function readBody(): ?string
    {
        $max    = max(0, (int) (setting('AuthSecurity.hmacMaxBodySize') ?? 1_048_576));
        $length = $this->request->getHeaderLine('Content-Length');

        if ($length !== '' && (! ctype_digit($length) || (int) $length > $max)) {
            return null;
        }

        $body = (string) $this->request->getBody();

        return strlen($body) > $max ? null : $body;
    }

    /**
     * The request target as sent by the client: the raw `REQUEST_URI` path and
     * query (falls back to the parsed URI when the server variable is absent).
     */
    protected function requestTarget(): string
    {
        $uri = $this->request instanceof IncomingRequest ? (string) $this->request->getServer('REQUEST_URI') : '';

        if ($uri === '') {
            $parsed = $this->request->getUri();
            $uri    = '/' . ltrim($parsed->getPath(), '/') . ($parsed->getQuery() !== '' ? '?' . $parsed->getQuery() : '');
        }

        // Absolute-form request targets ("http://host/path") keep only path+query.
        if (preg_match('#\A[a-z][a-z0-9+.-]*://[^/]*(/.*)?\z#i', $uri, $m) === 1) {
            $uri = $m[1] ?? '/';
        }

        return explode('#', $uri, 2)[0];
    }

    /**
     * Records the nonce of a verified request. False when it was already used
     * within the window, or when the cache cannot persist it (fail closed:
     * without a working cache replay protection would silently be off).
     */
    protected function consumeNonce(string $keyId, string $nonce): bool
    {
        $key = self::NONCE_CACHE_PREFIX . hash('sha256', $keyId . '|' . $nonce);
        $ttl = 2 * max(1, (int) (setting('AuthSecurity.hmacTimestampTolerance') ?? 300)) + 1;

        try {
            $cache = service('cache');

            $seen = $cache->get($key);

            if ($seen !== null) {
                return false;
            }

            $cache->save($key, 1, $ttl);
            $stored = $cache->get($key);

            if ($stored === null) {
                log_message('critical', 'HMAC authentication refused: the cache handler does not persist values, so nonce replay protection cannot work.');

                return false;
            }
        } catch (Throwable $e) {
            log_message('critical', 'HMAC nonce store failed: {message}', ['message' => $e->getMessage()]);

            return false;
        }

        return true;
    }

    /**
     * Whether the key has not been used for longer than
     * `AuthSecurity::$unusedAccessTokenLifetime`.
     */
    protected function isUnused(HmacToken $token): bool
    {
        $last = $token->last_used_at;

        return $last instanceof Time
            && $last->isBefore(Time::now()->subSeconds((int) service('settings')->get('AuthSecurity.unusedAccessTokenLifetime')));
    }

    /**
     * The uniform failure: never reveals which check failed.
     */
    protected function fail(): Result
    {
        return new Result([
            'success' => false,
            'reason'  => lang('AuthFactors.hmacInvalidSignature'),
        ]);
    }
}
