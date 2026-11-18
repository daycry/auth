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

use Cose\Key\Ec2Key;
use Cose\Key\RsaKey;
use Daycry\Auth\Exceptions\JoseException;
use OpenSSLAsymmetricKey;
use Throwable;

/**
 * Public JSON Web Keys (RFC 7517) for the asymmetric algorithms this library
 * verifies: RSA (RS256/384/512) and EC P-256/P-384/P-521 (ES256/384/512).
 *
 * Only public keys are accepted from the outside world; any private member
 * makes the key invalid so a careless client can never hand us its secret.
 */
final class Jwk
{
    /**
     * Curve name => [COSE curve id, coordinate length in bytes, OpenSSL curve name].
     *
     * @var array<string, array{0: int, 1: int, 2: string}>
     */
    public const CURVES = [
        'P-256' => [Ec2Key::CURVE_P256, 32, 'prime256v1'],
        'P-384' => [Ec2Key::CURVE_P384, 48, 'secp384r1'],
        'P-521' => [Ec2Key::CURVE_P521, 66, 'secp521r1'],
    ];

    /**
     * Minimum accepted RSA modulus size in bits.
     */
    public const MIN_RSA_BITS = 2048;

    /**
     * Members that only exist on private (or symmetric) keys.
     */
    private const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

    /**
     * RFC 7638 JWK SHA-256 thumbprint, base64url encoded.
     *
     * @param array<string, mixed> $jwk
     *
     * @throws JoseException
     */
    public static function thumbprint(array $jwk): string
    {
        $required = match ($jwk['kty'] ?? null) {
            'RSA'   => ['e', 'kty', 'n'],
            'EC'    => ['crv', 'kty', 'x', 'y'],
            default => throw JoseException::unsupported('key type'),
        };

        $members = [];

        foreach ($required as $name) {
            if (! isset($jwk[$name]) || ! is_string($jwk[$name]) || $jwk[$name] === '') {
                throw JoseException::malformed('missing JWK member ' . $name);
            }
            $members[$name] = $jwk[$name];
        }

        $json = json_encode($members, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        return Base64Url::encode(hash('sha256', $json, true));
    }

    /**
     * Rejects private or symmetric key material and unusable public keys.
     *
     * @param array<string, mixed> $jwk
     *
     * @throws JoseException
     */
    public static function assertPublic(array $jwk): void
    {
        foreach (self::PRIVATE_MEMBERS as $member) {
            if (array_key_exists($member, $jwk)) {
                throw JoseException::malformed('JWK contains private key material');
            }
        }

        if (isset($jwk['use']) && $jwk['use'] !== 'sig') {
            throw JoseException::unsupported('JWK use other than sig');
        }

        self::toPem($jwk);
    }

    /**
     * Converts a public JWK to a PEM SubjectPublicKeyInfo accepted by OpenSSL.
     *
     * @param array<string, mixed> $jwk
     *
     * @throws JoseException
     */
    public static function toPem(array $jwk): string
    {
        try {
            $pem = match ($jwk['kty'] ?? null) {
                'RSA'   => self::rsaToPem($jwk),
                'EC'    => self::ecToPem($jwk),
                default => throw JoseException::unsupported('key type'),
            };
        } catch (JoseException $e) {
            throw $e;
        } catch (Throwable) {
            throw JoseException::malformed('unusable public key');
        }

        // OpenSSL rejects EC points that are not on the curve here.
        $key = openssl_pkey_get_public($pem);
        if (! $key instanceof OpenSSLAsymmetricKey) {
            throw JoseException::malformed('unusable public key');
        }

        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw JoseException::malformed('unusable public key');
        }
        if ($jwk['kty'] === 'RSA' && ($details['bits'] ?? 0) < self::MIN_RSA_BITS) {
            throw JoseException::unsupported('RSA key shorter than ' . self::MIN_RSA_BITS . ' bits');
        }

        return $pem;
    }

    /**
     * Builds the public JWK of a PEM key (public or private).
     *
     * @return array<string, string>
     *
     * @throws JoseException
     */
    public static function fromPem(string $pem, ?string $kid = null, ?string $alg = null): array
    {
        $key = str_contains($pem, 'PRIVATE KEY')
            ? openssl_pkey_get_private($pem)
            : openssl_pkey_get_public($pem);

        if (! $key instanceof OpenSSLAsymmetricKey) {
            throw JoseException::malformed('unreadable PEM key');
        }

        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw JoseException::malformed('unreadable PEM key');
        }

        if ($details['type'] === OPENSSL_KEYTYPE_RSA) {
            if ($details['bits'] < self::MIN_RSA_BITS) {
                throw JoseException::unsupported('RSA key shorter than ' . self::MIN_RSA_BITS . ' bits');
            }
            $jwk = [
                'kty' => 'RSA',
                'n'   => Base64Url::encode(ltrim($details['rsa']['n'], "\x00")),
                'e'   => Base64Url::encode(ltrim($details['rsa']['e'], "\x00")),
            ];
        } elseif ($details['type'] === OPENSSL_KEYTYPE_EC) {
            $crv = null;

            foreach (self::CURVES as $name => [, , $opensslName]) {
                if ($details['ec']['curve_name'] === $opensslName) {
                    $crv = $name;
                }
            }
            if ($crv === null) {
                throw JoseException::unsupported('EC curve');
            }
            $length = self::CURVES[$crv][1];
            $jwk    = [
                'kty' => 'EC',
                'crv' => $crv,
                'x'   => Base64Url::encode(str_pad($details['ec']['x'], $length, "\x00", STR_PAD_LEFT)),
                'y'   => Base64Url::encode(str_pad($details['ec']['y'], $length, "\x00", STR_PAD_LEFT)),
            ];
        } else {
            throw JoseException::unsupported('key type');
        }

        $jwk['use'] = 'sig';
        if ($alg !== null) {
            $jwk['alg'] = $alg;
        }
        $jwk['kid'] = $kid ?? self::thumbprint($jwk);

        return $jwk;
    }

    /**
     * @param array<string, mixed> $jwk
     */
    private static function rsaToPem(array $jwk): string
    {
        $n = self::member($jwk, 'n');
        $e = self::member($jwk, 'e');

        return RsaKey::create([
            RsaKey::TYPE   => RsaKey::TYPE_RSA,
            RsaKey::DATA_N => $n,
            RsaKey::DATA_E => $e,
        ])->asPem();
    }

    /**
     * @param array<string, mixed> $jwk
     */
    private static function ecToPem(array $jwk): string
    {
        $crv = $jwk['crv'] ?? null;
        if (! is_string($crv) || ! isset(self::CURVES[$crv])) {
            throw JoseException::unsupported('EC curve');
        }
        [$curveId, $length] = self::CURVES[$crv];

        $x = self::member($jwk, 'x');
        $y = self::member($jwk, 'y');
        if (strlen($x) !== $length || strlen($y) !== $length) {
            throw JoseException::malformed('EC coordinate length');
        }

        return Ec2Key::create([
            Ec2Key::TYPE       => Ec2Key::TYPE_EC2,
            Ec2Key::DATA_CURVE => $curveId,
            Ec2Key::DATA_X     => $x,
            Ec2Key::DATA_Y     => $y,
        ])->asPEM();
    }

    /**
     * @param array<string, mixed> $jwk
     */
    private static function member(array $jwk, string $name): string
    {
        if (! isset($jwk[$name]) || ! is_string($jwk[$name]) || $jwk[$name] === '') {
            throw JoseException::malformed('missing JWK member ' . $name);
        }

        return Base64Url::decode($jwk[$name]);
    }
}
