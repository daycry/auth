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

use Closure;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\OidcRefreshToken;
use Daycry\Auth\Exceptions\OidcException;

/**
 * Validates protocol parameters used by the OpenID Connect provider.
 */
final class OidcRequestParser
{
    public const SUPPORTED_PROMPTS = ['none', 'login', 'consent', 'select_account'];

    /**
     * Validates the parameters of a request whose client and redirect URI
     * are already trusted.
     *
     * @param array<string, mixed>                                $params
     * @param Closure(array<string, mixed>, string, int): ?string $readParam
     * @param Closure(?string, OidcClient): list<string>          $requestedScopes
     * @param Closure(): bool                                     $requirePkceForConfidentialClients
     *
     * @return array<string, mixed>
     */
    public static function authorizationParameters(
        array $params,
        OidcClient $client,
        string $redirectUri,
        ?string $state,
        Closure $readParam,
        Closure $requestedScopes,
        Closure $requirePkceForConfidentialClients,
    ): array {
        if (array_key_exists('request', $params)) {
            throw new OidcException('request_not_supported', 'Request objects are not supported.');
        }
        if (array_key_exists('request_uri', $params)) {
            throw new OidcException('request_uri_not_supported', 'request_uri is not supported.');
        }

        $responseType = $readParam($params, 'response_type', 64);
        if ($responseType === null) {
            throw new OidcException('invalid_request', 'response_type is required.');
        }
        if ($responseType !== 'code') {
            throw new OidcException('unsupported_response_type', 'Only the authorization code flow is supported.');
        }

        $responseMode = $readParam($params, 'response_mode', 32);
        if ($responseMode !== null && $responseMode !== 'query') {
            throw new OidcException('invalid_request', 'Only response_mode=query is supported.');
        }

        $scopes = $requestedScopes($readParam($params, 'scope', 2000), $client);
        $nonce  = $readParam($params, 'nonce', 255);

        $challenge = self::codeChallenge(
            $readParam($params, 'code_challenge', 128),
            $readParam($params, 'code_challenge_method', 16),
            $client,
            $requirePkceForConfidentialClients,
        );
        $prompt = self::prompts($readParam($params, 'prompt', 128));
        $maxAge = self::maxAge($readParam($params, 'max_age', 10));

        try {
            $loginHint = $readParam($params, 'login_hint', 255);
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
            'max_age'        => $maxAge,
            'login_hint'     => $loginHint,
        ];
    }

    /**
     * A bounded single-valued string parameter; null when absent or empty.
     *
     * @param array<string, mixed> $params
     *
     * @throws OidcException invalid_request when malformed.
     */
    public static function parameter(array $params, string $name, int $maxLength): ?string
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
     * Parses a space-delimited scope string (RFC 6749 §3.3 syntax).
     *
     * @return list<string>
     */
    public static function scopes(?string $scope): array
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
     * @param Closure(): bool $requirePkceForConfidentialClients
     */
    private static function codeChallenge(
        ?string $challenge,
        ?string $method,
        OidcClient $client,
        Closure $requirePkceForConfidentialClients,
    ): ?string {
        if ($challenge === null) {
            if ($method !== null) {
                throw new OidcException('invalid_request', 'code_challenge_method without code_challenge.');
            }
            if ($client->isPublic() || $requirePkceForConfidentialClients()) {
                throw new OidcException('invalid_request', 'PKCE with code_challenge_method=S256 is required.');
            }

            return null;
        }
        if ($method !== 'S256') {
            throw new OidcException('invalid_request', 'Only code_challenge_method=S256 is supported.');
        }
        if (preg_match('/\A[A-Za-z0-9_-]{43}\z/', $challenge) !== 1) {
            throw new OidcException('invalid_request', 'Malformed code_challenge.');
        }

        return $challenge;
    }

    /**
     * @return list<string>
     */
    private static function prompts(?string $value): array
    {
        $prompts = $value === null ? [] : array_values(array_unique(explode(' ', $value)));
        if (array_diff($prompts, self::SUPPORTED_PROMPTS) !== []) {
            throw new OidcException('invalid_request', 'Unsupported prompt value.');
        }
        if (in_array('none', $prompts, true) && count($prompts) > 1) {
            throw new OidcException('invalid_request', 'prompt=none cannot be combined with other values.');
        }

        return $prompts;
    }

    private static function maxAge(?string $value): ?int
    {
        if ($value !== null && preg_match('/\A\d{1,9}\z/', $value) !== 1) {
            throw new OidcException('invalid_request', 'max_age must be a non-negative integer.');
        }

        return $value === null ? null : (int) $value;
    }
}
