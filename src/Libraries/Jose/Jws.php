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

namespace Daycry\Auth\Libraries\Jose;

use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Interfaces\JwksProviderInterface;
use JsonException;
use OpenSSLAsymmetricKey;

/**
 * Compact JWS (RFC 7515) signing and verification for asymmetric algorithms.
 *
 * Deliberately narrow: only RS256/384/512 and ES256/384/512, no `none`, no
 * HMAC (a public key must never be usable as an HMAC secret), no `crit`
 * extensions, no embedded `jwk`/`jku`/`x5u` key resolution. Callers always
 * supply the trusted keys; claim semantics are validated by the caller with
 * {@see self::validateTimeClaims()} plus their own `iss`/`aud` checks.
 */
final class Jws
{
    /**
     * Algorithm => [key type, OpenSSL digest, EC curve or null].
     *
     * @var array<string, array{0: string, 1: int, 2: string|null}>
     */
    public const ALGORITHMS = [
        'RS256' => ['RSA', OPENSSL_ALGO_SHA256, null],
        'RS384' => ['RSA', OPENSSL_ALGO_SHA384, null],
        'RS512' => ['RSA', OPENSSL_ALGO_SHA512, null],
        'ES256' => ['EC', OPENSSL_ALGO_SHA256, 'P-256'],
        'ES384' => ['EC', OPENSSL_ALGO_SHA384, 'P-384'],
        'ES512' => ['EC', OPENSSL_ALGO_SHA512, 'P-521'],
    ];

    /**
     * Splits a compact JWS without verifying it.
     *
     * @return array{header: array<string, mixed>, payload: array<string, mixed>, signingInput: string, signature: string}
     *
     * @throws JoseException
     */
    public static function decode(string $compact): array
    {
        if (strlen($compact) > 16384) {
            throw JoseException::malformed('token too large');
        }

        $parts = explode('.', $compact);
        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
            throw JoseException::malformed('expected three non-empty segments');
        }

        $header  = self::jsonObject(Base64Url::decode($parts[0]));
        $payload = self::jsonObject(Base64Url::decode($parts[1]));

        return [
            'header'       => $header,
            'payload'      => $payload,
            'signingInput' => $parts[0] . '.' . $parts[1],
            'signature'    => Base64Url::decode($parts[2]),
        ];
    }

    /**
     * Verifies a compact JWS against a set of trusted public JWKs.
     *
     * @param list<array<string, mixed>> $keys              Trusted public keys.
     * @param list<string>               $allowedAlgorithms Subset of {@see self::ALGORITHMS}.
     *
     * @return array{header: array<string, mixed>, payload: array<string, mixed>, key: array<string, mixed>}
     *
     * @throws JoseException
     */
    public static function verify(string $compact, array $keys, array $allowedAlgorithms): array
    {
        $jws = self::decode($compact);
        $alg = self::assertAlgorithm($jws['header'], $allowedAlgorithms);

        if (array_key_exists('crit', $jws['header'])) {
            throw JoseException::unsupported('crit header');
        }

        $kid        = $jws['header']['kid'] ?? null;
        $candidates = [];

        foreach ($keys as $key) {
            if (! self::keyFitsAlgorithm($key, $alg)) {
                continue;
            }
            if (is_string($kid) && ($key['kid'] ?? null) !== $kid) {
                continue;
            }
            $candidates[] = $key;
        }

        if ($candidates === []) {
            throw JoseException::unknownKey();
        }

        foreach ($candidates as $key) {
            if (self::verifySignature($jws['signingInput'], $jws['signature'], $key, $alg)) {
                return ['header' => $jws['header'], 'payload' => $jws['payload'], 'key' => $key];
            }
        }

        throw JoseException::invalidSignature();
    }

    /**
     * Verifies against a remote JWKS, refreshing the set once when no key
     * matches (signing-key rotation at the issuer).
     *
     * @param list<string> $allowedAlgorithms
     *
     * @return array{header: array<string, mixed>, payload: array<string, mixed>, key: array<string, mixed>}
     *
     * @throws JoseException
     */
    public static function verifyWithProvider(string $compact, string $jwksUri, JwksProviderInterface $provider, array $allowedAlgorithms): array
    {
        try {
            return self::verify($compact, $provider->getKeys($jwksUri), $allowedAlgorithms);
        } catch (JoseException $e) {
            if ($e->getCode() !== JoseException::UNKNOWN_KEY) {
                throw $e;
            }
        }

        return self::verify($compact, $provider->getKeys($jwksUri, true), $allowedAlgorithms);
    }

    /**
     * Verifies the signature against a single public JWK (e.g. a DPoP proof key).
     *
     * @param array<string, mixed> $jwk
     * @param list<string>         $allowedAlgorithms
     *
     * @return array{header: array<string, mixed>, payload: array<string, mixed>, key: array<string, mixed>}
     *
     * @throws JoseException
     */
    public static function verifyWithKey(string $compact, array $jwk, array $allowedAlgorithms): array
    {
        Jwk::assertPublic($jwk);
        unset($jwk['kid']);
        $jws = self::decode($compact);
        $alg = self::assertAlgorithm($jws['header'], $allowedAlgorithms);

        if (array_key_exists('crit', $jws['header'])) {
            throw JoseException::unsupported('crit header');
        }
        if (! self::keyFitsAlgorithm($jwk, $alg)) {
            throw JoseException::unknownKey();
        }
        if (! self::verifySignature($jws['signingInput'], $jws['signature'], $jwk, $alg)) {
            throw JoseException::invalidSignature();
        }

        return ['header' => $jws['header'], 'payload' => $jws['payload'], 'key' => $jwk];
    }

    /**
     * Signs a payload with a PEM private key.
     *
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $header  Extra header members (`kid`, `typ`, `jwk`, ...).
     *
     * @throws JoseException
     */
    public static function sign(array $payload, string $privateKeyPem, string $alg, array $header = []): string
    {
        if (! isset(self::ALGORITHMS[$alg])) {
            throw JoseException::unsupported('algorithm ' . $alg);
        }
        [$kty, $digest, $curve] = self::ALGORITHMS[$alg];

        $key = openssl_pkey_get_private($privateKeyPem);
        if (! $key instanceof OpenSSLAsymmetricKey) {
            throw JoseException::malformed('unreadable private key');
        }
        $details = openssl_pkey_get_details($key);
        $type    = $kty === 'RSA' ? OPENSSL_KEYTYPE_RSA : OPENSSL_KEYTYPE_EC;
        if ($details === false || $details['type'] !== $type) {
            throw JoseException::unsupported('key does not match ' . $alg);
        }
        if ($curve !== null && $details['ec']['curve_name'] !== Jwk::CURVES[$curve][2]) {
            throw JoseException::unsupported('curve does not match ' . $alg);
        }
        if ($kty === 'RSA' && $details['bits'] < Jwk::MIN_RSA_BITS) {
            throw JoseException::unsupported('RSA key shorter than ' . Jwk::MIN_RSA_BITS . ' bits');
        }

        $header = ['alg' => $alg] + $header;
        $input  = Base64Url::encode(self::json($header)) . '.' . Base64Url::encode(self::json($payload));

        if (! openssl_sign($input, $signature, $key, $digest)) {
            throw JoseException::unsupported('signing failed');
        }

        if ($curve !== null) {
            $signature = self::derToRaw($signature, Jwk::CURVES[$curve][1]);
        }

        return $input . '.' . Base64Url::encode($signature);
    }

    /**
     * Validates `exp`, `nbf` and `iat` against the current time.
     *
     * @param array<string, mixed> $payload
     *
     * @throws JoseException
     */
    public static function validateTimeClaims(array $payload, int $leeway = 60, ?int $now = null, bool $requireExp = true): void
    {
        $now ??= time();

        foreach (['exp', 'nbf', 'iat'] as $claim) {
            if (array_key_exists($claim, $payload) && ! is_int($payload[$claim])) {
                throw JoseException::invalidClaims($claim . ' is not an integer');
            }
        }

        if (! isset($payload['exp'])) {
            if ($requireExp) {
                throw JoseException::invalidClaims('exp is missing');
            }
        } elseif ($now >= $payload['exp'] + $leeway) {
            throw JoseException::invalidClaims('token expired');
        }

        if (isset($payload['nbf']) && $now < $payload['nbf'] - $leeway) {
            throw JoseException::invalidClaims('token not yet valid');
        }

        if (isset($payload['iat']) && $now < $payload['iat'] - $leeway) {
            throw JoseException::invalidClaims('token issued in the future');
        }
    }

    /**
     * Checks an `aud` claim (string or array) contains the expected audience.
     *
     * @param array<string, mixed> $payload
     */
    public static function audienceContains(array $payload, string $audience): bool
    {
        $aud = $payload['aud'] ?? null;

        if (is_string($aud)) {
            return hash_equals($aud, $audience);
        }

        if (is_array($aud)) {
            foreach ($aud as $candidate) {
                if (is_string($candidate) && hash_equals($candidate, $audience)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $header
     * @param list<string>         $allowedAlgorithms
     */
    private static function assertAlgorithm(array $header, array $allowedAlgorithms): string
    {
        $alg = $header['alg'] ?? null;

        if (! is_string($alg) || ! isset(self::ALGORITHMS[$alg]) || ! in_array($alg, $allowedAlgorithms, true)) {
            throw JoseException::unsupported('algorithm');
        }

        return $alg;
    }

    /**
     * @param array<string, mixed> $key
     */
    private static function keyFitsAlgorithm(array $key, string $alg): bool
    {
        [$kty, , $curve] = self::ALGORITHMS[$alg];

        if (($key['kty'] ?? null) !== $kty) {
            return false;
        }
        if ($curve !== null && ($key['crv'] ?? null) !== $curve) {
            return false;
        }
        if (isset($key['alg']) && $key['alg'] !== $alg) {
            return false;
        }

        return ! (isset($key['use']) && $key['use'] !== 'sig');
    }

    /**
     * @param array<string, mixed> $jwk
     */
    private static function verifySignature(string $input, string $signature, array $jwk, string $alg): bool
    {
        [, $digest, $curve] = self::ALGORITHMS[$alg];

        try {
            $pem = Jwk::toPem($jwk);
        } catch (JoseException) {
            return false;
        }

        if ($curve !== null) {
            $length = Jwk::CURVES[$curve][1];
            if (strlen($signature) !== 2 * $length) {
                return false;
            }

            $signature = self::rawToDer($signature, $length);
        }

        return openssl_verify($input, $signature, $pem, $digest) === 1;
    }

    /**
     * ECDSA R||S (JWS) to DER SEQUENCE { INTEGER r, INTEGER s } (OpenSSL).
     */
    private static function rawToDer(string $raw, int $length): string
    {
        $integer = static function (string $value): string {
            $value = ltrim($value, ' ');
            if ($value === '' || ord($value[0]) > 0x7F) {
                $value = ' ' . $value;
            }

            return '' . self::derLength(strlen($value)) . $value;
        };

        $body = $integer(substr($raw, 0, $length)) . $integer(substr($raw, $length));

        return '0' . self::derLength(strlen($body)) . $body;
    }

    /**
     * DER ECDSA signature (OpenSSL) to fixed-length R||S (JWS).
     *
     * @throws JoseException
     */
    private static function derToRaw(string $der, int $length): string
    {
        $offset = 0;
        if (($der[$offset++] ?? '') !== '0') {
            throw JoseException::malformed('ECDSA signature');
        }
        self::readDerLength($der, $offset);

        $raw = '';

        for ($i = 0; $i < 2; $i++) {
            if (($der[$offset++] ?? '') !== '') {
                throw JoseException::malformed('ECDSA signature');
            }
            $size  = self::readDerLength($der, $offset);
            $value = ltrim(substr($der, $offset, $size), ' ');
            $offset += $size;
            if (strlen($value) > $length) {
                throw JoseException::malformed('ECDSA signature');
            }
            $raw .= str_pad($value, $length, ' ', STR_PAD_LEFT);
        }

        return $raw;
    }

    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = ltrim(pack('N', $length), ' ');

        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function readDerLength(string $der, int &$offset): int
    {
        $first = ord($der[$offset++] ?? ' ');
        if ($first < 0x80) {
            return $first;
        }

        $count  = $first & 0x7F;
        $length = 0;

        for ($i = 0; $i < $count; $i++) {
            $length = ($length << 8) | ord($der[$offset++] ?? ' ');
        }

        return $length;
    }

    /**
     * @return array<string, mixed>
     */
    private static function jsonObject(string $json): array
    {
        try {
            $data = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw JoseException::malformed('invalid JSON');
        }

        if (! is_array($data) || ! str_starts_with(ltrim($json), '{')) {
            throw JoseException::malformed('expected a JSON object');
        }

        return $data;
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function json(array $data): string
    {
        return json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }
}
