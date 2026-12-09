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

namespace Daycry\Auth\Libraries\Oidc;

use CodeIgniter\Events\Events;
use Daycry\Auth\Entities\OidcAuthorizationCode;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\OidcRefreshToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\JoseException;
use Daycry\Auth\Exceptions\OidcException;
use Daycry\Auth\Interfaces\OidcClaimsResolverInterface;
use Daycry\Auth\Interfaces\OidcClientRepositoryInterface;
use Daycry\Auth\Interfaces\OidcConsentRepositoryInterface;
use Daycry\Auth\Interfaces\OidcProviderInterface;
use Daycry\Auth\Interfaces\OidcTokenRepositoryInterface;
use Daycry\Auth\Libraries\Jose\Base64Url;
use Daycry\Auth\Libraries\Jose\Jwk;
use Daycry\Auth\Libraries\Jose\Jws;

/**
 * Default OpenID Connect provider (`service('oidcProvider')`).
 *
 * Authorization code flow only (OIDC Core 1.0 §3.1) with PKCE S256
 * (RFC 7636), `iss` in authorization responses (RFC 9207), RFC 9068 JWT
 * access tokens, rotating refresh tokens with reuse detection (RFC 9700),
 * revocation (RFC 7009) and RP-initiated logout validation.
 */
class OidcProvider implements OidcProviderInterface
{
    /**
     * Audit event types recorded by the provider.
     */
    public const AUDIT_CODE_REPLAY = 'oidc.code_replay';

    public const AUDIT_REFRESH_REUSE    = 'oidc.refresh_reuse';
    public const AUDIT_CONSENT_GRANTED  = 'oidc.consent_granted';
    public const AUDIT_CONSENT_REVOKED  = 'oidc.consent_revoked';
    public const AUDIT_TOKENS_REVOKED   = 'oidc.tokens_revoked';
    public const SUPPORTED_ALGORITHMS   = ['RS256', 'ES256'];
    public const SUPPORTED_PROMPTS      = ['none', 'login', 'consent', 'select_account'];
    protected const ACCESS_TOKEN_TYPE   = 'at+jwt';
    protected const JTI_DENYLIST_PREFIX = 'oidc_revoked_jti_';

    /**
     * Parsed signing keys (first = active).
     *
     * @var list<array{kid: string, alg: string, pem: string|null, jwk: array<string, string>}>|null
     */
    protected ?array $keys = null;

    // ------------------------------------------------------------------
    // Collaborators and configuration
    // ------------------------------------------------------------------

    protected function clients(): OidcClientRepositoryInterface
    {
        return service('oidcClientRepository');
    }

    protected function tokens(): OidcTokenRepositoryInterface
    {
        return service('oidcTokenRepository');
    }

    protected function consents(): OidcConsentRepositoryInterface
    {
        return service('oidcConsentRepository');
    }

    protected function claimsResolver(): OidcClaimsResolverInterface
    {
        return service('oidcClaimsResolver');
    }

    /**
     * Reads `AuthIdentityProvider.<name>`.
     */
    protected function config(string $name): mixed
    {
        return setting('AuthIdentityProvider.' . $name);
    }

    protected function lifetime(string $name, int $default): int
    {
        return max(1, (int) ($this->config($name) ?? $default));
    }

    /**
     * {@inheritDoc}
     */
    public function issuer(): string
    {
        $issuer = (string) ($this->config('issuer') ?? '');
        $parts  = parse_url($issuer);

        if (
            $issuer === '' || $parts === false || strtolower((string) ($parts['scheme'] ?? '')) !== 'https'
                           || ($parts['host'] ?? '') === '' || isset($parts['query']) || isset($parts['fragment'])
                           || isset($parts['user']) || isset($parts['pass']) || str_ends_with($issuer, '/')
        ) {
            throw OidcException::misconfigured('The OpenID Connect issuer must be an absolute https URL without query, fragment or trailing slash.');
        }

        return $issuer;
    }

    /**
     * The `aud` of issued access tokens (the userinfo resource).
     */
    protected function accessTokenAudience(): string
    {
        $audience = (string) ($this->config('accessTokenAudience') ?? '');

        return $audience !== '' ? $audience : $this->issuer();
    }

    /**
     * Parses and validates the configured signing keys once.
     *
     * @return list<array{kid: string, alg: string, pem: string|null, jwk: array<string, string>}>
     */
    protected function signingKeys(): array
    {
        if ($this->keys !== null) {
            return $this->keys;
        }

        $configured = $this->config('signingKeys');
        if (! is_array($configured) || $configured === []) {
            throw OidcException::misconfigured('No OpenID Connect signing key is configured.');
        }

        $keys = [];
        $kids = [];

        foreach (array_values($configured) as $index => $entry) {
            $kid    = is_array($entry) ? ($entry['kid'] ?? null) : null;
            $alg    = is_array($entry) ? ($entry['alg'] ?? null) : null;
            $source = is_array($entry) ? ($entry['privateKey'] ?? null) : null;

            if (! is_string($kid) || preg_match('/\A[\x21-\x7E]{1,128}\z/', $kid) !== 1 || in_array($kid, $kids, true)) {
                throw OidcException::misconfigured('Each signing key needs a unique printable kid.');
            }
            if (! is_string($alg) || ! in_array($alg, self::SUPPORTED_ALGORITHMS, true)) {
                throw OidcException::misconfigured('Signing key ' . $kid . ': alg must be RS256 or ES256.');
            }

            $pem       = $this->loadPem($source, $kid);
            $isPrivate = str_contains($pem, 'PRIVATE KEY');
            if ($index === 0 && ! $isPrivate) {
                throw OidcException::misconfigured('The active signing key (' . $kid . ') must be a private key.');
            }

            try {
                $jwk = Jwk::fromPem($pem, $kid, $alg);
            } catch (JoseException) {
                throw OidcException::misconfigured('Signing key ' . $kid . ' is not a usable RSA (>= 2048 bits) or EC key.');
            }
            if (($alg === 'RS256' && $jwk['kty'] !== 'RSA') || ($alg === 'ES256' && ($jwk['crv'] ?? null) !== 'P-256')) {
                throw OidcException::misconfigured('Signing key ' . $kid . ' does not match ' . $alg . '.');
            }

            $kids[] = $kid;
            $keys[] = ['kid' => $kid, 'alg' => $alg, 'pem' => $isPrivate ? $pem : null, 'jwk' => $jwk];
        }

        return $this->keys = $keys;
    }

    /**
     * A PEM string, or the content of the PEM file at that path.
     */
    protected function loadPem(mixed $source, string $kid): string
    {
        if (! is_string($source) || $source === '') {
            throw OidcException::misconfigured('Signing key ' . $kid . ' has no privateKey.');
        }
        if (str_contains($source, '-----BEGIN')) {
            return $source;
        }
        if (! is_file($source) || ! is_readable($source)) {
            throw OidcException::misconfigured('Signing key ' . $kid . ': key file is not readable.');
        }

        $pem = (string) file_get_contents($source);
        if (! str_contains($pem, '-----BEGIN')) {
            throw OidcException::misconfigured('Signing key ' . $kid . ': key file is not PEM.');
        }

        return $pem;
    }

    /**
     * Public keys used to verify our own tokens.
     *
     * @return list<array<string, string>>
     */
    protected function publicKeys(): array
    {
        return array_map(static fn (array $key): array => $key['jwk'], $this->signingKeys());
    }

    /**
     * @return list<string>
     */
    protected function algorithms(): array
    {
        return array_values(array_unique(array_map(static fn (array $key): string => $key['alg'], $this->signingKeys())));
    }

    /**
     * Signs a payload with the active key.
     *
     * @param array<string, mixed> $payload
     */
    protected function sign(array $payload, string $type): string
    {
        $key = $this->signingKeys()[0];

        try {
            return Jws::sign($payload, (string) $key['pem'], $key['alg'], ['typ' => $type, 'kid' => $key['kid']]);
        } catch (JoseException) {
            throw OidcException::misconfigured('The active signing key cannot sign.');
        }
    }

    // ------------------------------------------------------------------
    // Metadata
    // ------------------------------------------------------------------

    /**
     * {@inheritDoc}
     */
    public function discovery(): array
    {
        $claims = array_merge(
            ['iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'amr', 'at_hash'],
            $this->claimsResolver()->supportedClaims(),
        );

        return [
            'issuer'                                         => $this->issuer(),
            'authorization_endpoint'                         => $this->endpoint('oidc-authorize'),
            'token_endpoint'                                 => $this->endpoint('oidc-token'),
            'userinfo_endpoint'                              => $this->endpoint('oidc-userinfo'),
            'jwks_uri'                                       => $this->endpoint('oidc-jwks'),
            'revocation_endpoint'                            => $this->endpoint('oidc-revoke'),
            'end_session_endpoint'                           => $this->endpoint('oidc-logout'),
            'scopes_supported'                               => $this->supportedScopes(),
            'response_types_supported'                       => ['code'],
            'response_modes_supported'                       => ['query'],
            'grant_types_supported'                          => ['authorization_code', 'refresh_token'],
            'subject_types_supported'                        => ['public'],
            'id_token_signing_alg_values_supported'          => $this->algorithms(),
            'token_endpoint_auth_methods_supported'          => OidcClient::AUTH_METHODS,
            'revocation_endpoint_auth_methods_supported'     => OidcClient::AUTH_METHODS,
            'code_challenge_methods_supported'               => ['S256'],
            'claims_supported'                               => array_values(array_unique(array_merge(['sub'], $claims))),
            'prompt_values_supported'                        => ['none', 'login', 'consent'],
            'authorization_response_iss_parameter_supported' => true,
            'request_parameter_supported'                    => false,
            'request_uri_parameter_supported'                => false,
            'claims_parameter_supported'                     => false,
        ];
    }

    /**
     * {@inheritDoc}
     */
    public function jwks(): array
    {
        return ['keys' => $this->publicKeys()];
    }

    /**
     * Absolute URL of a named route of the `oidc` group.
     */
    protected function endpoint(string $route): string
    {
        if (route_to($route) === false) {
            throw OidcException::misconfigured('The OpenID Connect route ' . $route . ' is not registered.');
        }

        return url_to($route);
    }

    /**
     * @return list<string>
     */
    protected function supportedScopes(): array
    {
        $scopes = array_filter((array) ($this->config('scopesSupported') ?? []), is_string(...));

        return array_values(array_unique(array_merge(['openid'], $scopes)));
    }

    // ------------------------------------------------------------------
    // Clients and consent
    // ------------------------------------------------------------------

    /**
     * {@inheritDoc}
     */
    public function findClient(string $clientId): ?OidcClient
    {
        $client = $this->clients()->findByClientId($clientId);

        return $client instanceof OidcClient && ! $client->isRevoked() ? $client : null;
    }

    /**
     * {@inheritDoc}
     */
    public function needsConsent(User $user, OidcClient $client, array $scopes, bool $forcePrompt = false): bool
    {
        if (! (bool) ($this->config('consentRequired') ?? true) || $client->isFirstParty()) {
            return false;
        }
        if ($forcePrompt) {
            return true;
        }

        $consent = $this->consents()->findActive((int) $user->id, (int) $client->id);

        return $consent === null || ! $consent->covers($scopes);
    }

    /**
     * {@inheritDoc}
     */
    public function grantConsent(User $user, OidcClient $client, array $scopes): void
    {
        $this->consents()->grant((int) $user->id, (int) $client->id, $scopes);

        service('auditLogger')->record(self::AUDIT_CONSENT_GRANTED, (int) $user->id, ['client_id' => $client->client_id, 'scopes' => $scopes]);
        Events::trigger('oidc-consent-granted', $user, $client->client_id, $scopes);
    }

    /**
     * {@inheritDoc}
     */
    public function revokeConsent(User $user, string $clientId): bool
    {
        $client = $this->clients()->findByClientId($clientId);
        if (! $client instanceof OidcClient) {
            return false;
        }

        $revoked = $this->consents()->revoke((int) $user->id, (int) $client->id);
        $tokens  = $this->tokens()->revokeForUser((int) $user->id, (int) $client->id);
        if (! $revoked && $tokens === 0) {
            return false;
        }

        service('auditLogger')->record(self::AUDIT_CONSENT_REVOKED, (int) $user->id, ['client_id' => $client->client_id]);
        Events::trigger('oidc-consent-revoked', $user, $client->client_id);

        return true;
    }

    /**
     * {@inheritDoc}
     */
    public function connectedApps(User $user): array
    {
        return $this->consents()->activeForUser((int) $user->id);
    }

    // ------------------------------------------------------------------
    // Authorization endpoint
    // ------------------------------------------------------------------

    /**
     * {@inheritDoc}
     */
    public function validateAuthorizationRequest(array $params): array
    {
        $this->issuer();
        $this->signingKeys();

        // 1. Client and redirect URI: until both are validated nothing may be
        //    sent to the redirect URI (open redirector / code leakage).
        try {
            $clientId    = $this->param($params, 'client_id', 64);
            $redirectUri = $this->param($params, 'redirect_uri', 2000);
        } catch (OidcException) {
            throw OidcException::notRedirectable('invalid_request', 'Malformed client_id or redirect_uri.');
        }
        $client = $clientId === null ? null : $this->findClient($clientId);
        if (! $client instanceof OidcClient) {
            throw OidcException::notRedirectable('invalid_client', 'Unknown or revoked client.');
        }
        if ($redirectUri === null || ! $client->hasRedirectUri($redirectUri)) {
            throw OidcException::notRedirectable('invalid_request', 'The redirect_uri is not registered for this client.');
        }

        // 2. Everything else is reported to the (now trusted) redirect URI.
        $state = null;

        try {
            $state = $this->param($params, 'state', 1024);

            return $this->validateAuthorizationParameters($params, $client, $redirectUri, $state);
        } catch (OidcException $e) {
            throw $e->withRedirect($redirectUri, $state);
        }
    }

    /**
     * Validates the parameters of a request whose client and redirect URI
     * are already trusted.
     *
     * @param array<string, mixed> $params
     *
     * @return array<string, mixed>
     */
    protected function validateAuthorizationParameters(array $params, OidcClient $client, string $redirectUri, ?string $state): array
    {
        if (array_key_exists('request', $params)) {
            throw new OidcException('request_not_supported', 'Request objects are not supported.');
        }
        if (array_key_exists('request_uri', $params)) {
            throw new OidcException('request_uri_not_supported', 'request_uri is not supported.');
        }

        $responseType = $this->param($params, 'response_type', 64);
        if ($responseType === null) {
            throw new OidcException('invalid_request', 'response_type is required.');
        }
        if ($responseType !== 'code') {
            throw new OidcException('unsupported_response_type', 'Only the authorization code flow is supported.');
        }

        $responseMode = $this->param($params, 'response_mode', 32);
        if ($responseMode !== null && $responseMode !== 'query') {
            throw new OidcException('invalid_request', 'Only response_mode=query is supported.');
        }

        $scopes = $this->requestedScopes($this->param($params, 'scope', 2000), $client);
        $nonce  = $this->param($params, 'nonce', 255);

        // PKCE: S256 only; `plain` and a method without challenge are refused.
        $challenge = $this->param($params, 'code_challenge', 128);
        $method    = $this->param($params, 'code_challenge_method', 16);
        if ($challenge === null) {
            if ($method !== null) {
                throw new OidcException('invalid_request', 'code_challenge_method without code_challenge.');
            }
            if ($client->isPublic() || (bool) ($this->config('requirePkceForConfidentialClients') ?? true)) {
                throw new OidcException('invalid_request', 'PKCE with code_challenge_method=S256 is required.');
            }
        } elseif ($method !== 'S256') {
            throw new OidcException('invalid_request', 'Only code_challenge_method=S256 is supported.');
        } elseif (preg_match('/\A[A-Za-z0-9_-]{43}\z/', $challenge) !== 1) {
            throw new OidcException('invalid_request', 'Malformed code_challenge.');
        }

        $prompt = $this->param($params, 'prompt', 128);
        $prompt = $prompt === null ? [] : array_values(array_unique(explode(' ', $prompt)));
        if (array_diff($prompt, self::SUPPORTED_PROMPTS) !== []) {
            throw new OidcException('invalid_request', 'Unsupported prompt value.');
        }
        if (in_array('none', $prompt, true) && count($prompt) > 1) {
            throw new OidcException('invalid_request', 'prompt=none cannot be combined with other values.');
        }

        $maxAge = $this->param($params, 'max_age', 10);
        if ($maxAge !== null && preg_match('/\A\d{1,9}\z/', $maxAge) !== 1) {
            throw new OidcException('invalid_request', 'max_age must be a non-negative integer.');
        }

        try {
            $loginHint = $this->param($params, 'login_hint', 255);
        } catch (OidcException) {
            $loginHint = null;
        }

        return [
            'client_id'      => (string) $client->client_id,
            'redirect_uri'   => $redirectUri,
            'scopes'         => $scopes,
            'state'          => $state,
            'nonce'          => $nonce,
            'code_challenge' => $challenge,
            'prompt'         => $prompt,
            'max_age'        => $maxAge === null ? null : (int) $maxAge,
            'login_hint'     => $loginHint,
        ];
    }

    /**
     * Requested scopes the client may obtain. `openid` is mandatory; unknown
     * or disallowed scopes are ignored (OIDC Core §3.1.2.1).
     *
     * @return list<string>
     */
    protected function requestedScopes(?string $scope, OidcClient $client): array
    {
        $requested = $this->parseScopes($scope);
        if (! in_array('openid', $requested, true)) {
            throw new OidcException('invalid_scope', 'The openid scope is required.');
        }

        $allowed = array_intersect($this->supportedScopes(), $client->allowedScopes());
        $scopes  = array_values(array_intersect($requested, $allowed));
        if (! in_array('openid', $scopes, true)) {
            throw new OidcException('invalid_scope', 'The client may not request the openid scope.');
        }

        return $scopes;
    }

    /**
     * Parses a space-delimited scope string (RFC 6749 §3.3 syntax).
     *
     * @return list<string>
     */
    protected function parseScopes(?string $scope): array
    {
        if ($scope === null) {
            return [];
        }

        $scopes = OidcRefreshToken::splitList($scope);

        foreach ($scopes as $item) {
            if (preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/', $item) !== 1) {
                throw new OidcException('invalid_scope', 'Malformed scope.');
            }
        }

        return array_values(array_unique($scopes));
    }

    /**
     * {@inheritDoc}
     */
    public function issueAuthorizationCode(array $request, User $user, ?int $authTime, array $amr): string
    {
        $client = $this->findClient((string) $request['client_id']);
        if (! $client instanceof OidcClient || ! $client->hasRedirectUri((string) $request['redirect_uri'])) {
            throw OidcException::notRedirectable('invalid_client', 'Unknown or revoked client.');
        }
        $this->subject($user);

        return $this->tokens()->createAuthorizationCode(
            (int) $client->id,
            (int) $user->id,
            (string) $request['redirect_uri'],
            $request['scopes'],
            $request['nonce'],
            $request['code_challenge'],
            $authTime,
            $amr,
            $this->lifetime('authorizationCodeLifetime', 60),
        );
    }

    /**
     * {@inheritDoc}
     */
    public function authorizationResponseUri(string $redirectUri, array $params): string
    {
        $params['iss'] = $this->issuer();
        $query         = http_build_query(array_filter($params, static fn ($value): bool => $value !== null), '', '&', PHP_QUERY_RFC3986);

        return $redirectUri . (str_contains($redirectUri, '?') ? '&' : '?') . $query;
    }

    // ------------------------------------------------------------------
    // Token endpoint
    // ------------------------------------------------------------------

    /**
     * {@inheritDoc}
     */
    public function token(array $params, ?string $authorizationHeader): array
    {
        $this->issuer();
        $this->signingKeys();

        $client    = $this->authenticateClient($params, $authorizationHeader);
        $grantType = $this->param($params, 'grant_type', 64);

        return match ($grantType) {
            'authorization_code' => $this->authorizationCodeGrant($client, $params),
            'refresh_token'      => $this->refreshTokenGrant($client, $params),
            null                 => throw new OidcException('invalid_request', 'grant_type is required.'),
            default              => throw new OidcException('unsupported_grant_type', 'Unsupported grant_type.'),
        };
    }

    /**
     * Authenticates the client with its registered method (RFC 6749 §2.3).
     *
     * @param array<string, mixed> $params
     */
    protected function authenticateClient(array $params, ?string $authorizationHeader): OidcClient
    {
        $basic = null;
        if ($authorizationHeader !== null && trim($authorizationHeader) !== '') {
            if (preg_match('/\ABasic ([A-Za-z0-9+\/]+={0,2})\z/i', trim($authorizationHeader), $m) !== 1) {
                throw OidcException::invalidClient();
            }
            $decoded = base64_decode($m[1], true);
            if ($decoded === false || ! str_contains($decoded, ':')) {
                throw OidcException::invalidClient();
            }
            [$id, $secret] = explode(':', $decoded, 2);
            $basic         = [rawurldecode(str_replace('+', '%20', $id)), rawurldecode(str_replace('+', '%20', $secret))];
        }

        try {
            $postId     = $this->param($params, 'client_id', 64);
            $postSecret = $this->param($params, 'client_secret', 512);
        } catch (OidcException) {
            throw OidcException::invalidClient();
        }

        if ($basic !== null && $postSecret !== null) {
            throw new OidcException('invalid_request', 'Use a single client authentication method.', 400, false);
        }
        if ($basic !== null && $postId !== null && $postId !== $basic[0]) {
            throw OidcException::invalidClient();
        }

        $clientId = $basic[0] ?? $postId;
        $method   = $basic !== null ? OidcClient::AUTH_BASIC : ($postSecret !== null ? OidcClient::AUTH_POST : OidcClient::AUTH_NONE);
        $secret   = $basic[1] ?? $postSecret ?? '';
        $client   = $clientId === null || $clientId === '' ? null : $this->findClient($clientId);

        if (! $client instanceof OidcClient) {
            // Same work as a real check so timing does not reveal valid ids.
            hash_equals(str_repeat('0', 64), hash('sha256', $secret));

            throw OidcException::invalidClient();
        }
        if ($client->token_endpoint_auth_method !== $method) {
            throw OidcException::invalidClient();
        }
        if ($method !== OidcClient::AUTH_NONE && ! $this->clients()->verifySecret($client, $secret)) {
            throw OidcException::invalidClient();
        }

        return $client;
    }

    /**
     * `authorization_code` grant (OIDC Core §3.1.3).
     *
     * @param array<string, mixed> $params
     *
     * @return array<string, int|string>
     */
    protected function authorizationCodeGrant(OidcClient $client, array $params): array
    {
        $rawCode     = $this->param($params, 'code', 512);
        $redirectUri = $this->param($params, 'redirect_uri', 2000);
        $verifier    = $this->param($params, 'code_verifier', 128);
        if ($rawCode === null || $redirectUri === null) {
            throw new OidcException('invalid_request', 'code and redirect_uri are required.');
        }

        $code = $this->tokens()->findAuthorizationCode($rawCode);
        if (! $code instanceof OidcAuthorizationCode || $code->oidc_client_id !== (int) $client->id) {
            throw new OidcException('invalid_grant', 'Invalid authorization code.');
        }

        $scopes = $code->scopeList();
        $jti    = $this->newJti();
        $family = in_array('offline_access', $scopes, true) ? bin2hex(random_bytes(16)) : null;

        // Single use: exactly one request wins; a replay revokes what the
        // first exchange issued (RFC 6749 §4.1.2, RFC 9700 §4.2.4).
        if ($code->isUsed() || ! $this->tokens()->markAuthorizationCodeUsed((int) $code->id, $family, $jti)) {
            $this->revokeCodeGrant($rawCode);

            throw new OidcException('invalid_grant', 'Invalid authorization code.');
        }

        if ($code->isExpired() || ! hash_equals($code->redirect_uri, $redirectUri)) {
            throw new OidcException('invalid_grant', 'Invalid authorization code.');
        }

        if ($code->code_challenge !== null && $code->code_challenge !== '') {
            if ($verifier === null || preg_match('/\A[A-Za-z0-9._~-]{43,128}\z/', $verifier) !== 1
                                   || ! hash_equals($code->code_challenge, Base64Url::encode(hash('sha256', $verifier, true)))) {
                throw new OidcException('invalid_grant', 'PKCE verification failed.');
            }
        } elseif ($verifier !== null) {
            throw new OidcException('invalid_grant', 'Unexpected code_verifier.');
        }

        $user = $this->activeUser($code->user_id);
        if (! $user instanceof User) {
            throw new OidcException('invalid_grant', 'The user is no longer allowed to sign in.');
        }

        $refresh = null;
        if ($family !== null) {
            $refresh = $this->tokens()->createRefreshToken(
                (int) $client->id,
                (int) $user->id,
                $scopes,
                $code->auth_time,
                $code->amrList(),
                $this->lifetime('refreshTokenLifetime', 30 * DAY),
                $this->lifetime('refreshTokenFamilyLifetime', 90 * DAY),
                $family,
            )['token'];
        }

        $response = $this->tokenResponse($client, $user, $scopes, $code->auth_time, $code->amrList(), $code->nonce, $refresh, $jti);
        Events::trigger('oidc-tokens-issued', $user, (string) $client->client_id, 'authorization_code');

        return $response;
    }

    /**
     * Revokes the tokens issued by an already-used authorization code.
     */
    protected function revokeCodeGrant(string $rawCode): void
    {
        $code = $this->tokens()->findAuthorizationCode($rawCode);
        if (! $code instanceof OidcAuthorizationCode) {
            return;
        }

        if ($code->refresh_family !== null && $code->refresh_family !== '') {
            $this->tokens()->revokeRefreshFamily($code->refresh_family);
        }
        if ($code->access_token_jti !== null && $code->access_token_jti !== '') {
            $this->denylistJti($code->access_token_jti, $this->lifetime('accessTokenLifetime', 600) + 60);
        }

        service('auditLogger')->record(self::AUDIT_CODE_REPLAY, $code->user_id, ['oidc_client_id' => $code->oidc_client_id]);
        Events::trigger('oidc-code-replayed', $code->user_id, $code->oidc_client_id);
    }

    /**
     * `refresh_token` grant with rotation and reuse detection.
     *
     * @param array<string, mixed> $params
     *
     * @return array<string, int|string>
     */
    protected function refreshTokenGrant(OidcClient $client, array $params): array
    {
        $raw = $this->param($params, 'refresh_token', 512);
        if ($raw === null) {
            throw new OidcException('invalid_request', 'refresh_token is required.');
        }

        $token = $this->tokens()->findRefreshToken($raw);
        if (! $token instanceof OidcRefreshToken || $token->oidc_client_id !== (int) $client->id) {
            throw new OidcException('invalid_grant', 'Invalid refresh token.');
        }

        if ($token->isRevoked()) {
            if ($token->wasRotated()) {
                $this->refreshTokenReused($token);
            }

            throw new OidcException('invalid_grant', 'Invalid refresh token.');
        }
        if ($token->isExpired()) {
            throw new OidcException('invalid_grant', 'Invalid refresh token.');
        }

        $granted = $token->scopeList();
        $scopes  = $granted;
        if (array_key_exists('scope', $params)) {
            $requested = $this->parseScopes($this->param($params, 'scope', 2000));
            if ($requested === [] || array_diff($requested, $granted) !== []) {
                throw new OidcException('invalid_scope', 'The requested scope exceeds the original grant.');
            }
            $scopes = array_values(array_intersect($granted, $requested));
        }

        $user = $this->activeUser($token->user_id);
        if (! $user instanceof User) {
            $this->tokens()->revokeRefreshFamily($token->family);

            throw new OidcException('invalid_grant', 'The user is no longer allowed to sign in.');
        }

        $new = $this->tokens()->rotateRefreshToken($token, $this->lifetime('refreshTokenLifetime', 30 * DAY));
        if ($new === null) {
            // Lost a concurrent rotation: the same token was presented twice.
            $this->refreshTokenReused($token);

            throw new OidcException('invalid_grant', 'Invalid refresh token.');
        }

        $response = $this->tokenResponse($client, $user, $scopes, $token->auth_time, $token->amrList(), null, $new, $this->newJti());
        Events::trigger('oidc-tokens-issued', $user, (string) $client->client_id, 'refresh_token');

        return $response;
    }

    /**
     * A rotated refresh token was presented again: revoke the whole family.
     */
    protected function refreshTokenReused(OidcRefreshToken $token): void
    {
        $this->tokens()->revokeRefreshFamily($token->family);

        service('auditLogger')->record(self::AUDIT_REFRESH_REUSE, $token->user_id, ['oidc_client_id' => $token->oidc_client_id, 'family' => $token->family]);
        Events::trigger('oidc-refresh-token-reused', $token->user_id, $token->oidc_client_id);
    }

    /**
     * Builds the token response.
     *
     * @param list<string> $scopes
     * @param list<string> $amr
     *
     * @return array<string, int|string>
     */
    protected function tokenResponse(OidcClient $client, User $user, array $scopes, ?int $authTime, array $amr, ?string $nonce, ?string $refreshToken, string $jti): array
    {
        $lifetime    = $this->lifetime('accessTokenLifetime', 600);
        $accessToken = $this->accessToken($client, $user, $scopes, $authTime, $amr, $jti, $lifetime);

        $response = [
            'access_token' => $accessToken,
            'token_type'   => 'Bearer',
            'expires_in'   => $lifetime,
            'scope'        => implode(' ', $scopes),
        ];
        if (in_array('openid', $scopes, true)) {
            $response['id_token'] = $this->idToken($client, $user, $scopes, $authTime, $amr, $nonce, $accessToken);
        }
        if ($refreshToken !== null) {
            $response['refresh_token'] = $refreshToken;
        }

        return $response;
    }

    /**
     * RFC 9068 JWT access token.
     *
     * @param list<string> $scopes
     * @param list<string> $amr
     */
    protected function accessToken(OidcClient $client, User $user, array $scopes, ?int $authTime, array $amr, string $jti, int $lifetime): string
    {
        $now     = time();
        $payload = [
            'iss'       => $this->issuer(),
            'sub'       => $this->subject($user),
            'aud'       => $this->accessTokenAudience(),
            'client_id' => (string) $client->client_id,
            'scope'     => implode(' ', $scopes),
            'iat'       => $now,
            'exp'       => $now + $lifetime,
            'jti'       => $jti,
        ];
        if ($authTime !== null) {
            $payload['auth_time'] = $authTime;
        }
        if ($amr !== []) {
            $payload['amr'] = $amr;
        }

        return $this->sign($payload, self::ACCESS_TOKEN_TYPE);
    }

    /**
     * OIDC ID token with the claims of the granted scopes.
     *
     * @param list<string> $scopes
     * @param list<string> $amr
     */
    protected function idToken(OidcClient $client, User $user, array $scopes, ?int $authTime, array $amr, ?string $nonce, string $accessToken): string
    {
        $now      = time();
        $protocol = [
            'iss'     => $this->issuer(),
            'sub'     => $this->subject($user),
            'aud'     => (string) $client->client_id,
            'iat'     => $now,
            'exp'     => $now + $this->lifetime('idTokenLifetime', 600),
            'at_hash' => Base64Url::encode(substr(hash('sha256', $accessToken, true), 0, 16)),
        ];
        if ($authTime !== null) {
            $protocol['auth_time'] = $authTime;
        }
        if ($nonce !== null) {
            $protocol['nonce'] = $nonce;
        }
        if ($amr !== []) {
            $protocol['amr'] = $amr;
        }

        $claims = array_diff_key($this->claimsResolver()->resolve($user, $scopes, $client), array_flip(OidcClaimsResolver::RESERVED));

        return $this->sign($protocol + $claims, 'JWT');
    }

    // ------------------------------------------------------------------
    // UserInfo, revocation, logout
    // ------------------------------------------------------------------

    /**
     * {@inheritDoc}
     */
    public function userInfo(string $accessToken): array
    {
        $payload = $this->verifyAccessToken($accessToken, true);

        $scopes = OidcRefreshToken::splitList((string) $payload['scope']);
        if (! in_array('openid', $scopes, true)) {
            throw new OidcException('insufficient_scope', 'The access token lacks the openid scope.', 403, false);
        }

        $client = $this->findClient((string) $payload['client_id']);
        $user   = $this->userBySubject((string) $payload['sub']);
        if (! $client instanceof OidcClient || ! $user instanceof User) {
            throw new OidcException('invalid_token', 'The access token is no longer valid.', 401, false);
        }
        if ((bool) ($this->config('consentRequired') ?? true) && ! $client->isFirstParty()
            && $this->consents()->findActive((int) $user->id, (int) $client->id) === null) {
            throw new OidcException('invalid_token', 'The access token is no longer valid.', 401, false);
        }

        $claims = array_diff_key($this->claimsResolver()->resolve($user, $scopes, $client), array_flip(OidcClaimsResolver::RESERVED));

        return ['sub' => (string) $payload['sub']] + $claims;
    }

    /**
     * Verifies an access token issued by this provider.
     *
     * @return array<string, mixed>
     */
    protected function verifyAccessToken(string $token, bool $checkExpiry): array
    {
        $this->issuer();

        try {
            $result = Jws::verify($token, $this->publicKeys(), $this->algorithms());
            if ($checkExpiry) {
                Jws::validateTimeClaims($result['payload'], 30);
            }
        } catch (JoseException) {
            throw new OidcException('invalid_token', 'The access token is invalid.', 401, false);
        }

        $payload = $result['payload'];
        $type    = strtolower((string) ($result['header']['typ'] ?? ''));
        if (
            ! in_array($type, [self::ACCESS_TOKEN_TYPE, 'application/' . self::ACCESS_TOKEN_TYPE], true)
            || ! is_string($payload['iss'] ?? null) || ! hash_equals($this->issuer(), $payload['iss'])
            || ! Jws::audienceContains($payload, $this->accessTokenAudience())
            || ! is_string($payload['sub'] ?? null) || ! is_string($payload['client_id'] ?? null)
            || ! is_string($payload['scope'] ?? null) || ! is_string($payload['jti'] ?? null) || $payload['jti'] === ''
            || ! is_int($payload['exp'] ?? null)
        ) {
            throw new OidcException('invalid_token', 'The access token is invalid.', 401, false);
        }

        if ($checkExpiry && cache()->get($this->jtiKey($payload['jti'])) !== null) {
            throw new OidcException('invalid_token', 'The access token was revoked.', 401, false);
        }

        return $payload;
    }

    /**
     * {@inheritDoc}
     */
    public function revoke(array $params, ?string $authorizationHeader): void
    {
        $this->issuer();
        $this->signingKeys();

        $client = $this->authenticateClient($params, $authorizationHeader);
        $token  = $this->param($params, 'token', 16384);
        if ($token === null) {
            throw new OidcException('invalid_request', 'token is required.', 400, false);
        }

        if (substr_count($token, '.') === 2) {
            try {
                $payload = $this->verifyAccessToken($token, false);
            } catch (OidcException) {
                return;
            }
            if (hash_equals((string) $client->client_id, (string) $payload['client_id'])) {
                $remaining = (int) $payload['exp'] - time() + 60;
                if ($remaining > 0) {
                    $this->denylistJti((string) $payload['jti'], $remaining);
                }
            }

            return;
        }

        $refresh = $this->tokens()->findRefreshToken($token);
        if ($refresh instanceof OidcRefreshToken && $refresh->oidc_client_id === (int) $client->id) {
            // RFC 7009 §2.1: revoke the whole grant behind the refresh token.
            $this->tokens()->revokeRefreshFamily($refresh->family);
            service('auditLogger')->record(self::AUDIT_TOKENS_REVOKED, $refresh->user_id, ['client_id' => $client->client_id, 'reason' => 'revocation_endpoint']);
            Events::trigger('oidc-token-revoked', $refresh->user_id, (string) $client->client_id);
        }
    }

    /**
     * {@inheritDoc}
     */
    public function validateLogoutRequest(array $params): array
    {
        $this->issuer();

        try {
            $hint        = $this->param($params, 'id_token_hint', 16384);
            $clientId    = $this->param($params, 'client_id', 64);
            $redirectUri = $this->param($params, 'post_logout_redirect_uri', 2000);
            $state       = $this->param($params, 'state', 1024);
        } catch (OidcException) {
            throw OidcException::notRedirectable('invalid_request', 'Malformed logout request.');
        }

        $sub = null;
        if ($hint !== null) {
            // The signature must verify; expiry is irrelevant for a hint.
            try {
                $result = Jws::verify($hint, $this->publicKeys(), $this->algorithms());
            } catch (JoseException) {
                throw OidcException::notRedirectable('invalid_request', 'Invalid id_token_hint.');
            }
            $payload = $result['payload'];
            $type    = strtolower((string) ($result['header']['typ'] ?? 'jwt'));
            $aud     = $payload['aud'] ?? null;
            if ($type !== 'jwt' || ! is_string($payload['iss'] ?? null) || ! hash_equals($this->issuer(), $payload['iss'])
                                || ! is_string($payload['sub'] ?? null)) {
                throw OidcException::notRedirectable('invalid_request', 'Invalid id_token_hint.');
            }
            if ($clientId !== null && ! Jws::audienceContains($payload, $clientId)) {
                throw OidcException::notRedirectable('invalid_request', 'client_id does not match id_token_hint.');
            }
            $clientId ??= is_string($aud) ? $aud : (is_array($aud) && count($aud) === 1 && is_string($aud[0] ?? null) ? $aud[0] : null);
            $sub = $payload['sub'];
        }

        $client = $clientId === null ? null : $this->findClient($clientId);
        if ($redirectUri !== null && (! $client instanceof OidcClient || ! $client->hasPostLogoutRedirectUri($redirectUri))) {
            throw OidcException::notRedirectable('invalid_request', 'The post_logout_redirect_uri is not registered for this client.');
        }

        return ['client' => $client, 'redirect_uri' => $redirectUri, 'state' => $state, 'sub' => $sub];
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * A bounded single-valued string parameter; null when absent or empty.
     *
     * @param array<string, mixed> $params
     *
     * @throws OidcException invalid_request when malformed.
     */
    protected function param(array $params, string $name, int $maxLength): ?string
    {
        if (! array_key_exists($name, $params) || $params[$name] === null || $params[$name] === '') {
            return null;
        }

        $value = $params[$name];
        if (! is_string($value) || strlen($value) > $maxLength || preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            throw new OidcException('invalid_request', 'Malformed ' . $name . ' parameter.');
        }

        return $value;
    }

    /**
     * The `sub` of a user: their UUID.
     */
    protected function subject(User $user): string
    {
        $uuid = (string) ($user->uuid ?? '');
        if ($uuid === '') {
            throw OidcException::misconfigured('The user has no UUID (run the uuid migration backfill).');
        }

        return $uuid;
    }

    /**
     * A user that may still use the provider (exists, not banned, activated
     * when activation is required).
     */
    protected function activeUser(int $userId): ?User
    {
        $user = auth()->getProvider()->findById($userId);

        return $user instanceof User && ! $user->isBanned() && $user->isActivated() ? $user : null;
    }

    /**
     * The (active) user behind a `sub`.
     */
    protected function userBySubject(string $sub): ?User
    {
        if ($sub === '' || strlen($sub) > 64) {
            return null;
        }

        $user = auth()->getProvider()->findByCredentials(['uuid' => $sub]);
        if (! $user instanceof User || (string) $user->uuid !== $sub) {
            return null;
        }

        return $this->activeUser((int) $user->id);
    }

    protected function newJti(): string
    {
        return bin2hex(random_bytes(16));
    }

    protected function jtiKey(string $jti): string
    {
        return self::JTI_DENYLIST_PREFIX . hash('sha256', $jti);
    }

    /**
     * Denylists an access token id until it expires anyway.
     */
    protected function denylistJti(string $jti, int $ttl): void
    {
        cache()->save($this->jtiKey($jti), 1, max(1, $ttl));
    }
}
