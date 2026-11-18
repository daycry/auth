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

namespace Daycry\Auth\Interfaces;

use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\OidcConsent;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\OidcException;

/**
 * OpenID Connect provider protocol logic (`service('oidcProvider')`):
 * request validation, token issuance and verification. HTTP and session
 * handling live in the controllers.
 *
 * The normalized authorization request shape used below is:
 * `array{client_id: string, redirect_uri: string, scopes: list<string>,
 * state: string|null, nonce: string|null, code_challenge: string|null,
 * prompt: list<string>, max_age: int|null, login_hint: string|null}`.
 */
interface OidcProviderInterface
{
    /**
     * The validated issuer identifier.
     *
     * @throws OidcException When the provider is misconfigured.
     */
    public function issuer(): string;

    /**
     * The OpenID Provider Metadata document (OIDC Discovery 1.0).
     *
     * @return array<string, mixed>
     */
    public function discovery(): array;

    /**
     * The public JSON Web Key Set (never private key material).
     *
     * @return array{keys: list<array<string, string>>}
     */
    public function jwks(): array;

    /**
     * An active (not revoked) client.
     */
    public function findClient(string $clientId): ?OidcClient;

    /**
     * Validates an authorization request. Errors about the client or the
     * redirect URI are not redirectable; the rest carry the redirect target.
     *
     * @param array<string, mixed> $params Query parameters.
     *
     * @return array<string, mixed> The normalized request.
     *
     * @throws OidcException
     */
    public function validateAuthorizationRequest(array $params): array;

    /**
     * Whether the user must (again) consent before the client gets a code.
     *
     * @param list<string> $scopes
     */
    public function needsConsent(User $user, OidcClient $client, array $scopes, bool $forcePrompt = false): bool;

    /**
     * Records the user's consent for the scopes.
     *
     * @param list<string> $scopes
     */
    public function grantConsent(User $user, OidcClient $client, array $scopes): void;

    /**
     * Revokes a user's consent and every refresh token of that client.
     */
    public function revokeConsent(User $user, string $clientId): bool;

    /**
     * Applications the user granted access to.
     *
     * @return list<OidcConsent>
     */
    public function connectedApps(User $user): array;

    /**
     * Issues a single-use authorization code for a validated request.
     *
     * @param array<string, mixed> $request Normalized authorization request.
     * @param list<string>         $amr     Authentication methods references.
     *
     * @throws OidcException
     */
    public function issueAuthorizationCode(array $request, User $user, ?int $authTime, array $amr): string;

    /**
     * Builds the redirect for an authorization response (adds `iss`, RFC 9207).
     *
     * @param array<string, string|null> $params
     */
    public function authorizationResponseUri(string $redirectUri, array $params): string;

    /**
     * Token endpoint: authenticates the client and runs the grant.
     *
     * @param array<string, mixed> $params Form body.
     *
     * @return array<string, int|string> The token response.
     *
     * @throws OidcException
     */
    public function token(array $params, ?string $authorizationHeader): array;

    /**
     * UserInfo endpoint: the claims an access token gives access to.
     *
     * @return array<string, mixed>
     *
     * @throws OidcException `invalid_token` (401) or `insufficient_scope` (403).
     */
    public function userInfo(string $accessToken): array;

    /**
     * Revocation endpoint (RFC 7009). Unknown or foreign tokens are ignored.
     *
     * @param array<string, mixed> $params Form body.
     *
     * @throws OidcException Only for client authentication or malformed requests.
     */
    public function revoke(array $params, ?string $authorizationHeader): void;

    /**
     * Validates an RP-initiated logout request.
     *
     * @param array<string, mixed> $params Query parameters.
     *
     * @return array{client: OidcClient|null, redirect_uri: string|null, state: string|null, sub: string|null}
     *
     * @throws OidcException Never redirectable.
     */
    public function validateLogoutRequest(array $params): array;
}
