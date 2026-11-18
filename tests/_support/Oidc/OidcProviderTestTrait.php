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

namespace Tests\Support\Oidc;

use CodeIgniter\Config\Factories;
use Config\Services;
use Daycry\Auth\Config\AuthIdentityProvider;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Libraries\Jose\Base64Url;

/**
 * Enables the OpenID Connect provider for a test: injects its config with
 * real signing keys, registers the `oidc` routes and offers helpers.
 */
trait OidcProviderTestTrait
{
    public const OIDC_ISSUER   = 'https://idp.example.com';
    public const OIDC_REDIRECT = 'https://rp.example.com/callback';
    public const OIDC_LOGOUT   = 'https://rp.example.com/signed-out';

    /**
     * @var array<string, string>
     */
    private static array $oidcPems = [];

    /**
     * A cached private key: 'RSA' or an OpenSSL curve name.
     */
    public static function oidcPrivateKey(string $type = 'RSA'): string
    {
        if (! isset(self::$oidcPems[$type])) {
            $options = $type === 'RSA'
                ? ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]
                : ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $type];
            $key = openssl_pkey_new($options);
            openssl_pkey_export($key, $pem);
            self::$oidcPems[$type] = $pem;
        }

        return self::$oidcPems[$type];
    }

    /**
     * @param array<string, mixed> $overrides AuthIdentityProvider properties.
     */
    protected function enableOidc(array $overrides = []): AuthIdentityProvider
    {
        $config              = new AuthIdentityProvider();
        $config->enabled     = true;
        $config->issuer      = self::OIDC_ISSUER;
        $config->signingKeys = [['kid' => 'rsa-1', 'alg' => 'RS256', 'privateKey' => self::oidcPrivateKey()]];

        foreach ($overrides as $name => $value) {
            $config->{$name} = $value;
        }
        Factories::injectMock('config', 'AuthIdentityProvider', $config);

        // Flows below issue more requests than the default auth throttle.
        $this->injectMockAttributesSecurity(['requestLimit' => 10000]);

        Services::resetSingle('oidcProvider');
        $this->registerOidcRoutes();

        return $config;
    }

    protected function registerOidcRoutes(): void
    {
        $routes = service('routes');
        auth()->routes($routes);
        Services::injectMock('routes', $routes);
    }

    /**
     * @param list<string> $scopes
     *
     * @return array{client: OidcClient, secret: string|null}
     */
    protected function oidcClient(
        string $authMethod = OidcClient::AUTH_BASIC,
        array $scopes = ['openid', 'profile', 'email', 'offline_access'],
        bool $firstParty = false,
    ): array {
        return service('oidcClientRepository')->create(
            'Relying Party',
            [self::OIDC_REDIRECT],
            [self::OIDC_LOGOUT],
            $scopes,
            $authMethod,
            $firstParty,
        );
    }

    /**
     * @return array{0: string, 1: string} Verifier and S256 challenge.
     */
    protected function pkce(): array
    {
        $verifier = Base64Url::encode(random_bytes(32));

        return [$verifier, Base64Url::encode(hash('sha256', $verifier, true))];
    }

    /**
     * Query parameters of a redirect URL.
     *
     * @return array<string, string>
     */
    protected function redirectQuery(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    protected function basicAuth(string $clientId, string $secret): string
    {
        return 'Basic ' . base64_encode(urlencode($clientId) . ':' . urlencode($secret));
    }
}
