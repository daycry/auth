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

namespace Daycry\Auth\Libraries\Sso;

use CodeIgniter\HTTP\CURLRequest;
use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Libraries\Jose\Jws;
use JsonException;
use Throwable;

/**
 * OpenID Connect relying party for one enterprise connection: authorization
 * code flow with PKCE (S256), `state`, `nonce` and RFC 9207 `iss`.
 *
 * The ID token is always verified with {@see Jws::verifyWithProvider()}
 * against the issuer's JWKS (`service('jwksProvider')`), then `iss`, `aud`,
 * `azp`, `exp`, `iat`, `nbf` and `nonce` are checked. Endpoints come from the
 * discovery document (fetched over HTTPS, cached, issuer-checked) unless
 * configured explicitly. All endpoints must be HTTPS.
 *
 * Override `getJson()` / `postForm()` to add proxies or certificate pinning.
 */
class OidcClient
{
    public const LEEWAY = 60;

    public function __construct(
        protected int $timeout = 5,
        protected int $maxBytes = 262144,
        protected int $discoveryTtl = 3600,
    ) {
    }

    /**
     * Endpoints and capabilities of the provider.
     *
     * @param array<string, mixed> $config Normalised connection settings.
     *
     * @return array{authorization_endpoint: string, token_endpoint: string, jwks_uri: string, iss_parameter: bool}
     *
     * @throws SsoException
     */
    public function metadata(array $config): array
    {
        $issuer   = (string) $config['issuer'];
        $explicit = isset($config['authorization_endpoint'], $config['token_endpoint'], $config['jwks_uri']);
        $document = $explicit ? [] : $this->discovery($issuer);

        return [
            'authorization_endpoint' => $this->endpoint($config, $document, 'authorization_endpoint'),
            'token_endpoint'         => $this->endpoint($config, $document, 'token_endpoint'),
            'jwks_uri'               => $this->endpoint($config, $document, 'jwks_uri'),
            'iss_parameter'          => ($document['authorization_response_iss_parameter_supported'] ?? false) === true,
        ];
    }

    /**
     * An explicitly configured or discovered HTTPS endpoint.
     *
     * @param array<string, mixed> $config
     * @param array<string, mixed> $document
     *
     * @throws SsoException
     */
    protected function endpoint(array $config, array $document, string $key): string
    {
        $url = $config[$key] ?? $document[$key] ?? null;
        if (! is_string($url) || ! $this->isHttps($url)) {
            throw SsoException::failed('OIDC ' . $key . ' is missing or not https');
        }

        return $url;
    }

    /**
     * The authorization request URL.
     *
     * @param array<string, mixed> $config
     */
    public function authorizationUrl(array $config, string $redirectUri, string $state, string $nonce, string $codeVerifier, ?string $loginHint = null): string
    {
        $endpoint = $this->metadata($config)['authorization_endpoint'];
        $query    = [
            'response_type'         => 'code',
            'client_id'             => (string) $config['client_id'],
            'redirect_uri'          => $redirectUri,
            'scope'                 => implode(' ', (array) $config['scopes']),
            'state'                 => $state,
            'nonce'                 => $nonce,
            'code_challenge'        => self::challenge($codeVerifier),
            'code_challenge_method' => 'S256',
        ];
        if ($loginHint !== null && $loginHint !== '') {
            $query['login_hint'] = $loginHint;
        }

        return $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Exchanges the authorization code and returns the verified ID token claims.
     *
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     *
     * @throws SsoException
     */
    public function exchange(array $config, string $code, string $redirectUri, string $codeVerifier, string $nonce): array
    {
        $metadata = $this->metadata($config);
        $form     = [
            'grant_type'    => 'authorization_code',
            'code'          => $code,
            'redirect_uri'  => $redirectUri,
            'code_verifier' => $codeVerifier,
        ];
        $headers = ['Accept' => 'application/json'];

        if (($config['token_auth_method'] ?? 'client_secret_basic') === 'client_secret_post') {
            $form['client_id']     = (string) $config['client_id'];
            $form['client_secret'] = (string) $config['client_secret'];
        } else {
            $headers['Authorization'] = 'Basic ' . base64_encode(rawurlencode((string) $config['client_id']) . ':' . rawurlencode((string) $config['client_secret']));
        }

        $tokens  = $this->postForm($metadata['token_endpoint'], $form, $headers);
        $idToken = $tokens['id_token'] ?? null;
        if (! is_string($idToken) || $idToken === '') {
            throw SsoException::failed('the token response has no id_token');
        }

        return $this->verifyIdToken($config, $metadata['jwks_uri'], $idToken, $nonce);
    }

    /**
     * Verifies an ID token's signature and claims.
     *
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     *
     * @throws SsoException
     */
    public function verifyIdToken(array $config, string $jwksUri, string $idToken, string $nonce): array
    {
        try {
            $claims = Jws::verifyWithProvider($idToken, $jwksUri, service('jwksProvider'), array_values((array) $config['algorithms']))['payload'];
            Jws::validateTimeClaims($claims, self::LEEWAY);
        } catch (JoseException $e) {
            throw SsoException::failed('ID token rejected: ' . $e->getMessage(), $e);
        }

        $clientId  = (string) $config['client_id'];
        $audiences = is_array($claims['aud'] ?? null) ? $claims['aud'] : [$claims['aud'] ?? null];
        $azp       = $claims['azp'] ?? null;

        $checks = [
            'iss'   => is_string($claims['iss'] ?? null) && hash_equals((string) $config['issuer'], $claims['iss']),
            'aud'   => Jws::audienceContains($claims, $clientId),
            'azp'   => ($azp === null && count($audiences) === 1) || (is_string($azp) && hash_equals($clientId, $azp)),
            'iat'   => is_int($claims['iat'] ?? null),
            'nonce' => is_string($claims['nonce'] ?? null) && $nonce !== '' && hash_equals($nonce, $claims['nonce']),
            'sub'   => is_string($claims['sub'] ?? null) && $claims['sub'] !== '' && strlen($claims['sub']) <= 255,
        ];

        foreach ($checks as $claim => $valid) {
            if (! $valid) {
                throw SsoException::failed('ID token claim ' . $claim . ' is invalid');
            }
        }

        return $claims;
    }

    /**
     * RFC 7636 S256 code challenge.
     */
    public static function challenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    /**
     * The discovery document, cached and issuer-checked (OIDC Discovery §4.3).
     *
     * @return array<string, mixed>
     *
     * @throws SsoException
     */
    protected function discovery(string $issuer): array
    {
        $cache    = service('cache');
        $cacheKey = 'auth_oidc_discovery_' . hash('sha256', $issuer);
        $cached   = $cache->get($cacheKey);
        if (is_array($cached)) {
            return $cached;
        }

        $document = $this->getJson(rtrim($issuer, '/') . '/.well-known/openid-configuration');
        if (! is_string($document['issuer'] ?? null) || ! hash_equals($issuer, $document['issuer'])) {
            throw SsoException::failed('the discovery document issuer does not match');
        }

        $cache->save($cacheKey, $document, $this->discoveryTtl);

        return $document;
    }

    /**
     * GETs a JSON object over HTTPS.
     *
     * @return array<string, mixed>
     *
     * @throws SsoException
     */
    protected function getJson(string $url): array
    {
        return $this->request('GET', $url, ['headers' => ['Accept' => 'application/json']]);
    }

    /**
     * POSTs a form over HTTPS and decodes the JSON object response.
     *
     * @param array<string, string> $form
     * @param array<string, string> $headers
     *
     * @return array<string, mixed>
     *
     * @throws SsoException
     */
    protected function postForm(string $url, array $form, array $headers): array
    {
        return $this->request('POST', $url, ['headers' => $headers, 'form_params' => $form]);
    }

    /**
     * @param array<string, mixed> $options
     *
     * @return array<string, mixed>
     */
    private function request(string $method, string $url, array $options): array
    {
        if (! $this->isHttps($url)) {
            throw SsoException::failed('OIDC endpoints must use https');
        }

        try {
            /** @var CURLRequest $client */
            $client   = service('curlrequest', ['timeout' => $this->timeout, 'http_errors' => false], null, false);
            $response = $client->request($method, $url, $options + ['allow_redirects' => false]);
        } catch (Throwable $e) {
            throw SsoException::failed('OIDC request failed', $e);
        }

        $body = $response->getBody();
        if ($response->getStatusCode() !== 200 || ! is_string($body) || strlen($body) > $this->maxBytes) {
            throw SsoException::failed('OIDC endpoint answered HTTP ' . $response->getStatusCode());
        }

        try {
            $data = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw SsoException::failed('OIDC endpoint returned invalid JSON', $e);
        }

        return is_array($data) && ! array_is_list($data) ? $data : throw SsoException::failed('OIDC endpoint did not return an object');
    }

    private function isHttps(string $url): bool
    {
        return strtolower((string) parse_url($url, PHP_URL_SCHEME)) === 'https' && (string) parse_url($url, PHP_URL_HOST) !== '';
    }
}
