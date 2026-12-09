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

namespace Daycry\Auth\Config;

use CodeIgniter\Config\BaseConfig;

/**
 * OpenID Connect provider: this application acts as an identity provider
 * (authorization code flow only) for other applications.
 *
 * Disabled by default. While `$enabled` is false, `auth()->routes()` registers
 * no `oidc` routes and every endpoint answers 404. See docs/35-oidc-provider.md.
 *
 * Every property is read through `setting('AuthIdentityProvider.<name>')`, so
 * it can be overridden at runtime.
 */
class AuthIdentityProvider extends BaseConfig
{
    /**
     * Availability flag. OFF: the provider does not exist (no routes, 404).
     */
    public bool $enabled = false;

    /**
     * The issuer identifier (`iss`): an absolute `https` URL without query or
     * fragment, normally the application's base URL without trailing slash.
     * Discovery is served at `<issuer>/.well-known/openid-configuration`, so
     * the issuer must match the URL the routes are served from. Required when
     * enabled; endpoints fail closed (HTTP 500) while it is invalid.
     */
    public string $issuer = '';

    /**
     * Requests per minute per machine endpoint and client IP (IPv6 /64).
     */
    public int $endpointRequestsPerMinute = 120;

    /**
     * Signing keys. The FIRST entry is the active key (signs every ID token
     * and access token); the others are only published in the JWKS so tokens
     * signed before a rotation still verify. Each entry:
     *
     *  - `kid`        Key id published in the JWKS and the JWS header.
     *  - `alg`        `RS256` (RSA >= 2048 bits) or `ES256` (P-256).
     *  - `privateKey` PEM string, or the path of a PEM file
     *                 (`php spark auth:oidc keys:generate <path>`).
     *
     * Keep private keys outside the web root and out of version control.
     *
     * @var list<array{kid: string, alg: string, privateKey: string}>
     */
    public array $signingKeys = [];

    /**
     * Authorization code lifetime in seconds (single use).
     */
    public int $authorizationCodeLifetime = 60;

    /**
     * Access token (RFC 9068 JWT) lifetime in seconds.
     */
    public int $accessTokenLifetime = 600;

    /**
     * ID token lifetime in seconds.
     */
    public int $idTokenLifetime = 600;

    /**
     * Sliding refresh-token lifetime in seconds (every rotation issues a new
     * token valid for this long, capped by the family lifetime below).
     */
    public int $refreshTokenLifetime = 30 * DAY;

    /**
     * Absolute lifetime of a refresh-token family in seconds, measured from
     * the authorization code exchange. Rotation never extends it.
     */
    public int $refreshTokenFamilyLifetime = 90 * DAY;

    /**
     * How long (seconds) a pending authorization request survives in the
     * session while the user signs in or decides on consent.
     */
    public int $authorizationRequestLifetime = 600;

    /**
     * Audience (`aud`) of issued access tokens. Empty = the issuer, which is
     * what the userinfo endpoint expects.
     */
    public string $accessTokenAudience = '';

    /**
     * Scopes this provider understands. `openid` is mandatory in every
     * request; unknown or client-disallowed scopes are ignored. Add custom
     * scopes here and map them to claims in `$scopeClaims`.
     *
     * @var list<string>
     */
    public array $scopesSupported = ['openid', 'profile', 'email', 'offline_access'];

    /**
     * Scope => claims released for it (ID token and userinfo). Standard
     * claims are resolved by `service('oidcClaimsResolver')`; claims it does
     * not know are omitted unless you replace the resolver.
     *
     * @var array<string, list<string>>
     */
    public array $scopeClaims = [
        'profile' => ['name', 'preferred_username', 'updated_at'],
        'email'   => ['email', 'email_verified'],
    ];

    /**
     * Require PKCE (S256) from confidential clients too. Public clients
     * always require it; `plain` is never accepted.
     */
    public bool $requirePkceForConfidentialClients = true;

    /**
     * Ask the user for consent before releasing data to a client that is not
     * marked first-party. A grant is remembered per user, client and scopes.
     */
    public bool $consentRequired = true;
}
