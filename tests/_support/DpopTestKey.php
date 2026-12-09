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

namespace Tests\Support;

use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Libraries\Jose\Jwk;
use Daycry\Auth\Libraries\Jose\Jws;

/**
 * A client-side DPoP key that signs RFC 9449 proofs for tests.
 */
final class DpopTestKey
{
    /**
     * @var array<string, string>
     */
    private static array $pems = [];

    public readonly string $privatePem;

    /**
     * @var array<string, string>
     */
    public readonly array $publicJwk;

    public function __construct(public readonly string $alg = 'ES256', string $slot = 'a')
    {
        $cacheKey = $alg . ':' . $slot;
        if (! isset(self::$pems[$cacheKey])) {
            $options = str_starts_with($alg, 'RS')
                ? ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]
                : ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'];
            $key = openssl_pkey_new($options);
            openssl_pkey_export($key, $pem);
            self::$pems[$cacheKey] = $pem;
        }

        $this->privatePem = self::$pems[$cacheKey];
        $jwk              = Jwk::fromPem($this->privatePem);
        unset($jwk['kid'], $jwk['use']);
        $this->publicJwk = $jwk;
    }

    /**
     * RFC 7638 thumbprint of the public key.
     */
    public function thumbprint(): string
    {
        return Jwk::thumbprint($this->publicJwk);
    }

    /**
     * Signs a proof.
     *
     * @param array<string, mixed> $claims Overrides / extra claims (`null` removes one).
     * @param array<string, mixed> $header Overrides of the protected header.
     */
    public function proof(string $method, string $url, ?string $accessToken = null, array $claims = [], array $header = []): string
    {
        $payload = [
            'jti' => bin2hex(random_bytes(12)),
            'htm' => $method,
            'htu' => $url,
            'iat' => time(),
        ];
        if ($accessToken !== null) {
            $payload['ath'] = Base64Url::encode(hash('sha256', $accessToken, true));
        }

        $payload = array_filter(array_replace($payload, $claims), static fn ($value): bool => $value !== null);

        return Jws::sign($payload, $this->privatePem, $this->alg, array_replace(['typ' => 'dpop+jwt', 'jwk' => $this->publicJwk], $header));
    }
}
