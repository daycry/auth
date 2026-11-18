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

namespace Daycry\Auth\Libraries\Dpop;

use Daycry\Auth\Exceptions\DpopException;
use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Interfaces\DpopProofValidatorInterface;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Libraries\Jose\Jwk;
use Daycry\Auth\Libraries\Jose\Jws;
use RuntimeException;

/**
 * RFC 9449 §4.3 proof validation on top of the shared JOSE foundation.
 *
 * Checks, in order: a single compact JWS no larger than 8 KiB; `typ` =
 * `dpop+jwt`; an allowed asymmetric `alg`; a public `jwk` header
 * ({@see Jwk::assertPublic()}); the signature with that key
 * ({@see Jws::verifyWithKey()}); `htm`; `htu` (scheme/host lower-cased, default
 * port, query and fragment dropped); `iat` inside the configured window;
 * the server nonce when required; `ath` when an access token is presented;
 * and finally a single use of `jti` (cached for the window, per key).
 */
class DpopProofValidator implements DpopProofValidatorInterface
{
    /**
     * HKDF info string of the stateless nonce key.
     */
    public const NONCE_INFO = 'daycry/auth dpop nonce v1';

    /**
     * Seconds a proof `iat` may lie in the future (clock skew).
     */
    protected int $futureLeeway = 60;

    /**
     * {@inheritDoc}
     */
    public function validate(string $proof, string $method, string $url, ?string $accessToken = null): string
    {
        $config = $this->config();
        $proof  = trim($proof);

        if ($proof === '' || strlen($proof) > 8192 || str_contains($proof, ',') || preg_match('/\s/', $proof) === 1) {
            throw DpopException::invalid('missing, multiple or oversized proof');
        }

        try {
            $header = Jws::decode($proof)['header'];
            if (($header['typ'] ?? null) !== 'dpop+jwt') {
                throw DpopException::invalid('typ');
            }
            if (! is_array($header['jwk'] ?? null)) {
                throw DpopException::invalid('jwk header');
            }

            /** @var array<string, mixed> $jwk */
            $jwk = $header['jwk'];
            Jwk::assertPublic($jwk);
            $claims = Jws::verifyWithKey($proof, $jwk, $config['algorithms'])['payload'];
            $jkt    = Jwk::thumbprint($jwk);
        } catch (JoseException $e) {
            throw DpopException::invalid($e->getMessage());
        }

        $jti = $claims['jti'] ?? null;
        if (! is_string($jti) || $jti === '' || strlen($jti) > 256) {
            throw DpopException::invalid('jti');
        }
        if (! is_string($claims['htm'] ?? null) || $claims['htm'] !== strtoupper($method)) {
            throw DpopException::invalid('htm');
        }
        $htu = is_string($claims['htu'] ?? null) ? $this->normalizeUrl($claims['htu']) : null;
        if ($htu === null || $htu !== $this->normalizeUrl($url)) {
            throw DpopException::invalid('htu');
        }

        $now = time();
        $iat = $claims['iat'] ?? null;
        if (! is_int($iat) || $iat > $now + $this->futureLeeway || $iat < $now - $config['proofLifetime']) {
            throw DpopException::invalid('iat outside the accepted window');
        }

        if ($config['nonce'] && (! is_string($claims['nonce'] ?? null) || ! $this->isValidNonce($claims['nonce']))) {
            throw DpopException::useNonce($this->nonce());
        }

        if ($accessToken !== null) {
            $ath = $claims['ath'] ?? null;
            if (! is_string($ath) || ! hash_equals(Base64Url::encode(hash('sha256', $accessToken, true)), $ath)) {
                throw DpopException::invalid('ath');
            }
        }

        $this->consumeJti($jkt, $jti, $config['proofLifetime'] + $this->futureLeeway);

        return $jkt;
    }

    /**
     * {@inheritDoc}
     */
    public function nonce(): string
    {
        return $this->nonceFor(intdiv(time(), $this->config()['proofLifetime']));
    }

    /**
     * A nonce is valid during its window and the next one.
     */
    protected function isValidNonce(string $nonce): bool
    {
        $window = intdiv(time(), $this->config()['proofLifetime']);

        return hash_equals($this->nonceFor($window), $nonce) || hash_equals($this->nonceFor($window - 1), $nonce);
    }

    /**
     * Stateless nonce: HMAC of the time window with a key derived from the
     * application encryption key.
     */
    protected function nonceFor(int $window): string
    {
        $secret = (string) config('Encryption')->key;
        if ($secret === '') {
            throw new RuntimeException('DPoP nonces need Encryption::$key to be set.');
        }

        return Base64Url::encode(hash_hmac('sha256', 'window:' . $window, hash_hkdf('sha256', $secret, 32, self::NONCE_INFO), true));
    }

    /**
     * Single use of a `jti` per key during the acceptance window.
     *
     * @throws DpopException On replay.
     */
    protected function consumeJti(string $jkt, string $jti, int $ttl): void
    {
        $cache = service('cache');
        $key   = 'auth_dpop_jti_' . hash('sha256', $jkt . '|' . $jti);

        if ($cache->get($key) !== null) {
            throw DpopException::invalid('replayed jti');
        }

        $cache->save($key, 1, $ttl);
    }

    /**
     * RFC 9449 §4.3 / RFC 3986 §6 normalisation used for both sides of `htu`.
     */
    public function normalizeUrl(string $url): ?string
    {
        $parts = parse_url($url);
        if ($parts === false || ! isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        $scheme = strtolower($parts['scheme']);
        if (! in_array($scheme, ['http', 'https'], true)) {
            return null;
        }

        $port = $parts['port'] ?? null;
        if (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)) {
            $port = null;
        }

        $path = $parts['path'] ?? '';

        return $scheme . '://' . strtolower($parts['host']) . ($port === null ? '' : ':' . $port) . ($path === '' ? '/' : $path);
    }

    /**
     * @return array{enabled: bool, required: bool, algorithms: list<string>, proofLifetime: int, nonce: bool}
     */
    protected function config(): array
    {
        $config     = (array) (setting('AuthSecurity.dpop') ?? []);
        $algorithms = array_values(array_intersect(
            array_map(strval(...), (array) ($config['algorithms'] ?? ['ES256', 'RS256'])),
            array_keys(Jws::ALGORITHMS),
        ));

        return [
            'enabled'       => (bool) ($config['enabled'] ?? false),
            'required'      => (bool) ($config['required'] ?? false),
            'algorithms'    => $algorithms,
            'proofLifetime' => max(1, (int) ($config['proofLifetime'] ?? 300)),
            'nonce'         => (bool) ($config['nonce'] ?? false),
        ];
    }
}
