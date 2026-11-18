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

namespace Tests\Libraries\Jose;

use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Interfaces\JwksProviderInterface;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Libraries\Jose\HttpJwksProvider;
use Daycry\Auth\Libraries\Jose\Jwk;
use Daycry\Auth\Libraries\Jose\Jws;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\TestCase;

/**
 * @internal
 */
final class JoseTest extends TestCase
{
    /**
     * @var array<string, string>
     */
    private static array $keys = [];

    public static function privateKey(string $type): string
    {
        if (! isset(self::$keys[$type])) {
            $options = $type === 'RSA'
                ? ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]
                : ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $type];
            $key = openssl_pkey_new($options);
            openssl_pkey_export($key, $pem);
            self::$keys[$type] = $pem;
        }

        return self::$keys[$type];
    }

    public function testBase64UrlRoundTripAndStrictness(): void
    {
        $this->assertSame('_-8', Base64Url::encode("\xff\xef"));
        $this->assertSame("\xff\xef", Base64Url::decode('_-8'));

        foreach (['_-8=', 'a+b', 'abcde', 'a b'] as $invalid) {
            try {
                Base64Url::decode($invalid);
                $this->fail('Accepted invalid base64url ' . $invalid);
            } catch (JoseException $e) {
                $this->assertSame(JoseException::MALFORMED, $e->getCode());
            }
        }
    }

    public function testRfc7638ThumbprintVector(): void
    {
        $jwk = [
            'kty' => 'RSA',
            'n'   => '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
            'e'   => 'AQAB',
            'alg' => 'RS256',
            'kid' => '2011-04-29',
        ];

        $this->assertSame('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', Jwk::thumbprint($jwk));
    }

    #[DataProvider('provideSignAndVerifyRoundTrip')]
    public function testSignAndVerifyRoundTrip(string $keyType, string $alg): void
    {
        $private = self::privateKey($keyType);
        $jwk     = Jwk::fromPem($private, 'k1', $alg);

        $this->assertArrayNotHasKey('d', $jwk);
        $this->assertSame('sig', $jwk['use']);

        $token  = Jws::sign(['sub' => 'abc', 'exp' => time() + 60], $private, $alg, ['kid' => 'k1', 'typ' => 'JWT']);
        $result = Jws::verify($token, [$jwk], [$alg]);

        $this->assertSame('abc', $result['payload']['sub']);
        $this->assertSame('JWT', $result['header']['typ']);

        // Same public key re-derived from the PEM thumbprint must match.
        $this->assertSame(Jwk::thumbprint($jwk), Jwk::thumbprint(Jwk::fromPem(Jwk::toPem($jwk))));
    }

    /**
     * @return iterable<string, array{0: string, 1: string}>
     */
    public static function provideSignAndVerifyRoundTrip(): iterable
    {
        yield 'RS256' => ['RSA', 'RS256'];

        yield 'RS512' => ['RSA', 'RS512'];

        yield 'ES256' => ['prime256v1', 'ES256'];

        yield 'ES384' => ['secp384r1', 'ES384'];

        yield 'ES512' => ['secp521r1', 'ES512'];
    }

    public function testTamperedPayloadIsRejected(): void
    {
        $private   = self::privateKey('prime256v1');
        $jwk       = Jwk::fromPem($private, 'k1');
        $token     = Jws::sign(['sub' => 'abc'], $private, 'ES256', ['kid' => 'k1']);
        [$h, , $s] = explode('.', $token);
        $forged    = $h . '.' . Base64Url::encode('{"sub":"admin"}') . '.' . $s;

        $this->expectExceptionCode(JoseException::INVALID_SIGNATURE);
        Jws::verify($forged, [$jwk], ['ES256']);
    }

    public function testWrongKeyIsRejected(): void
    {
        $signer = self::privateKey('prime256v1');
        $other  = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        openssl_pkey_export($other, $otherPem);

        $token = Jws::sign(['sub' => 'abc'], $signer, 'ES256');

        $this->expectExceptionCode(JoseException::INVALID_SIGNATURE);
        Jws::verify($token, [Jwk::fromPem($otherPem)], ['ES256']);
    }

    #[DataProvider('provideForbiddenAlgorithmsAreRejected')]
    public function testForbiddenAlgorithmsAreRejected(string $alg): void
    {
        $jwk   = Jwk::fromPem(self::privateKey('RSA'));
        $token = Base64Url::encode('{"alg":"' . $alg . '"}') . '.' . Base64Url::encode('{"sub":"a"}') . '.' . Base64Url::encode('sig');

        $this->expectExceptionCode(JoseException::UNSUPPORTED);
        Jws::verify($token, [$jwk], ['RS256', $alg]);
    }

    /**
     * @return iterable<string, array{0: string}>
     */
    public static function provideForbiddenAlgorithmsAreRejected(): iterable
    {
        yield 'none' => ['none'];

        yield 'HS256' => ['HS256'];

        yield 'PS256' => ['PS256'];
    }

    public function testAlgorithmMustBeAllowedByCaller(): void
    {
        $private = self::privateKey('RSA');
        $token   = Jws::sign(['sub' => 'a'], $private, 'RS256');

        $this->expectExceptionCode(JoseException::UNSUPPORTED);
        Jws::verify($token, [Jwk::fromPem($private)], ['ES256']);
    }

    public function testRsaKeyCannotVerifyAnEcAlgorithm(): void
    {
        $token = Jws::sign(['sub' => 'a'], self::privateKey('prime256v1'), 'ES256');

        $this->expectExceptionCode(JoseException::UNKNOWN_KEY);
        Jws::verify($token, [Jwk::fromPem(self::privateKey('RSA'))], ['ES256']);
    }

    public function testKidSelectsTheKeyAndUnknownKidFails(): void
    {
        $private = self::privateKey('prime256v1');
        $token   = Jws::sign(['sub' => 'a'], $private, 'ES256', ['kid' => 'missing']);

        $this->expectExceptionCode(JoseException::UNKNOWN_KEY);
        Jws::verify($token, [Jwk::fromPem($private, 'present')], ['ES256']);
    }

    public function testCritHeaderIsRejected(): void
    {
        $private = self::privateKey('prime256v1');
        $token   = Jws::sign(['sub' => 'a'], $private, 'ES256', ['crit' => ['exp'], 'exp' => 1]);

        $this->expectExceptionCode(JoseException::UNSUPPORTED);
        Jws::verify($token, [Jwk::fromPem($private)], ['ES256']);
    }

    public function testPrivateMaterialInJwkIsRejected(): void
    {
        $jwk      = Jwk::fromPem(self::privateKey('prime256v1'));
        $jwk['d'] = Base64Url::encode(str_repeat("\x01", 32));

        $this->expectExceptionCode(JoseException::MALFORMED);
        Jwk::assertPublic($jwk);
    }

    public function testPointOffTheCurveIsRejected(): void
    {
        $jwk      = Jwk::fromPem(self::privateKey('prime256v1'));
        $jwk['y'] = Base64Url::encode(str_repeat("\x01", 32));

        $this->expectException(JoseException::class);
        Jwk::toPem($jwk);
    }

    public function testShortRsaKeysAreRejected(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 1024]);
        openssl_pkey_export($key, $pem);

        $this->expectExceptionCode(JoseException::UNSUPPORTED);
        Jwk::fromPem($pem);
    }

    public function testVerifyWithKeyChecksTheGivenKeyOnly(): void
    {
        $private = self::privateKey('prime256v1');
        $jwk     = Jwk::fromPem($private);
        $token   = Jws::sign(['htm' => 'POST'], $private, 'ES256', ['typ' => 'dpop+jwt', 'jwk' => $jwk]);

        $this->assertSame('POST', Jws::verifyWithKey($token, $jwk, ['ES256'])['payload']['htm']);
    }

    public function testTimeClaims(): void
    {
        $now = 1_000_000;
        Jws::validateTimeClaims(['exp' => $now + 10, 'iat' => $now], 0, $now);

        foreach ([
            ['exp' => $now - 1],
            ['nbf' => $now + 100, 'exp' => $now + 200],
            ['iat' => $now + 100, 'exp' => $now + 200],
            ['exp' => (string) ($now + 10)],
            [],
        ] as $claims) {
            try {
                Jws::validateTimeClaims($claims, 0, $now);
                $this->fail('Accepted claims ' . json_encode($claims));
            } catch (JoseException $e) {
                $this->assertSame(JoseException::INVALID_CLAIMS, $e->getCode());
            }
        }
    }

    public function testAudience(): void
    {
        $this->assertTrue(Jws::audienceContains(['aud' => 'a'], 'a'));
        $this->assertTrue(Jws::audienceContains(['aud' => ['b', 'a']], 'a'));
        $this->assertFalse(Jws::audienceContains(['aud' => ['b']], 'a'));
        $this->assertFalse(Jws::audienceContains([], 'a'));
    }

    public function testMalformedTokens(): void
    {
        foreach (['', 'a.b', 'a.b.c.d', '..', 'e30.e30.', 'W10.e30.c2ln'] as $token) {
            try {
                Jws::decode($token);
                $this->fail('Decoded malformed token ' . $token);
            } catch (JoseException $e) {
                $this->assertSame(JoseException::MALFORMED, $e->getCode());
            }
        }
    }

    public function testJwksProviderRequiresHttpsAndDropsPrivateKeys(): void
    {
        $provider = new HttpJwksProvider();

        try {
            $provider->getKeys('http://idp.example/jwks');
            $this->fail('Accepted plain HTTP JWKS URI');
        } catch (JoseException $e) {
            $this->assertSame(JoseException::KEY_SET_UNAVAILABLE, $e->getCode());
        }

        $public  = Jwk::fromPem(self::privateKey('prime256v1'), 'pub');
        $private = $public + ['d' => Base64Url::encode(str_repeat("\x01", 32))];
        $keys    = $provider->parse(json_encode(['keys' => [$public, $private, 'junk', ['kty' => 'oct', 'k' => 'AA']]]));

        $this->assertSame([$public], $keys);
    }

    public function testJwksProviderCachesAndThrottlesForcedRefresh(): void
    {
        $public   = Jwk::fromPem(self::privateKey('prime256v1'), 'pub');
        $provider = new class ($public) extends HttpJwksProvider {
            public int $fetches = 0;

            /**
             * @param array<string, mixed> $key
             */
            public function __construct(private readonly array $key)
            {
                parent::__construct();
            }

            protected function fetch(string $jwksUri): string
            {
                $this->fetches++;

                return json_encode(['keys' => [$this->key]]);
            }
        };
        cache()->clean();

        $uri = 'https://idp.example/jwks';
        $provider->getKeys($uri);
        $provider->getKeys($uri);
        $this->assertSame(1, $provider->fetches);

        $provider->getKeys($uri, true);
        $provider->getKeys($uri, true);
        $this->assertSame(2, $provider->fetches, 'Second forced refresh within the throttle window must use the cache');
    }

    public function testVerifyWithProviderRefreshesOnceOnUnknownKid(): void
    {
        $private  = self::privateKey('prime256v1');
        $token    = Jws::sign(['sub' => 'a'], $private, 'ES256', ['kid' => 'new']);
        $provider = new class (Jwk::fromPem($private, 'new')) implements JwksProviderInterface {
            public array $calls = [];

            /**
             * @param array<string, mixed> $rotated
             */
            public function __construct(private readonly array $rotated)
            {
            }

            public function getKeys(string $jwksUri, bool $forceRefresh = false): array
            {
                $this->calls[] = $forceRefresh;

                return $forceRefresh ? [$this->rotated] : [];
            }
        };

        $result = Jws::verifyWithProvider($token, 'https://idp.example/jwks', $provider, ['ES256']);

        $this->assertSame('a', $result['payload']['sub']);
        $this->assertSame([false, true], $provider->calls);
    }
}
