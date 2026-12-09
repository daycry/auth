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

namespace Tests\Support\Sso;

use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Interfaces\JwksProviderInterface;
use Daycry\Auth\Libraries\Jose\Jwk;
use Daycry\Auth\Libraries\Jose\Jws;
use Daycry\Auth\Libraries\Sso\OidcClient;

/**
 * An in-memory OpenID provider: serves the discovery document and the token
 * endpoint (through an OidcClient whose HTTP methods are overridden) and the
 * JWKS (as a JwksProviderInterface). ID tokens are really signed (RS256).
 */
final class FakeOidcProvider extends OidcClient implements JwksProviderInterface
{
    public const ISSUER    = 'https://login.example.test';
    public const CLIENT_ID = 'client-123';

    /**
     * Claims merged into the next ID token.
     *
     * @var array<string, mixed>
     */
    public array $claims = [];

    /**
     * Header members of the next ID token (e.g. a forged `kid`).
     *
     * @var array<string, mixed>
     */
    public array $header = ['kid' => 'k1'];

    /**
     * Signing key name of the next ID token (another name = an unknown key).
     */
    public string $signWith = 'oidc';

    public bool $issParameterSupported = false;

    /**
     * The last token request form.
     *
     * @var array<string, string>
     */
    public array $lastTokenRequest = [];

    /**
     * The nonce the next ID token will carry; null = echo the requested one.
     */
    public ?string $nonce = null;

    private string $requestedNonce = '';

    /**
     * @return array<string, mixed>
     */
    public static function connectionConfig(array $overrides = []): array
    {
        return $overrides + [
            'issuer'        => self::ISSUER,
            'client_id'     => self::CLIENT_ID,
            'client_secret' => 'secret-xyz',
            'role_mapping'  => ['Admins' => 'admin'],
        ];
    }

    public function authorizationUrl(array $config, string $redirectUri, string $state, string $nonce, string $codeVerifier, ?string $loginHint = null): string
    {
        $this->requestedNonce = $nonce;

        return parent::authorizationUrl($config, $redirectUri, $state, $nonce, $codeVerifier, $loginHint);
    }

    public function getKeys(string $jwksUri, bool $forceRefresh = false): array
    {
        return [Jwk::fromPem(SamlTestIdp::pair('oidc')['key'], 'k1', 'RS256')];
    }

    protected function getJson(string $url): array
    {
        if ($url !== self::ISSUER . '/.well-known/openid-configuration') {
            throw SsoException::failed('unexpected URL ' . $url);
        }

        return [
            'issuer'                                         => self::ISSUER,
            'authorization_endpoint'                         => self::ISSUER . '/authorize',
            'token_endpoint'                                 => self::ISSUER . '/token',
            'jwks_uri'                                       => self::ISSUER . '/jwks',
            'authorization_response_iss_parameter_supported' => $this->issParameterSupported,
        ];
    }

    protected function postForm(string $url, array $form, array $headers): array
    {
        $this->lastTokenRequest = $form;
        if ($url !== self::ISSUER . '/token' || ($form['code'] ?? '') !== 'good-code') {
            throw SsoException::failed('invalid_grant');
        }

        return ['access_token' => 'at', 'token_type' => 'Bearer', 'id_token' => $this->idToken()];
    }

    public function idToken(): string
    {
        $claims = $this->claims + [
            'iss'            => self::ISSUER,
            'aud'            => self::CLIENT_ID,
            'sub'            => 'oidc-subject-1',
            'iat'            => time(),
            'exp'            => time() + 300,
            'nonce'          => $this->nonce ?? $this->requestedNonce,
            'email'          => 'jane@acme.test',
            'email_verified' => true,
        ];

        return Jws::sign(array_filter($claims, static fn ($value): bool => $value !== null), SamlTestIdp::pair($this->signWith)['key'], 'RS256', $this->header);
    }
}
