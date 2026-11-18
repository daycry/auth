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

namespace Daycry\Auth\Entities;

/**
 * A relying party registered with the OpenID Connect provider.
 *
 * @property string      $client_id                  Public client identifier.
 * @property int|string  $id
 * @property string      $name
 * @property string|null $secret_hash                SHA-256 (hex) of the client secret; null for public clients.
 * @property string      $token_endpoint_auth_method client_secret_basic | client_secret_post | none
 */
class OidcClient extends Entity
{
    public const AUTH_BASIC = 'client_secret_basic';
    public const AUTH_POST  = 'client_secret_post';
    public const AUTH_NONE  = 'none';

    /**
     * @var list<string>
     */
    public const AUTH_METHODS = [self::AUTH_BASIC, self::AUTH_POST, self::AUTH_NONE];

    protected $casts = [
        'id'          => 'integer',
        'first_party' => 'int_bool',
    ];
    protected $dates = ['revoked_at', 'created_at', 'updated_at'];

    /**
     * Public clients (native apps, SPAs) cannot keep a secret.
     */
    public function isPublic(): bool
    {
        return $this->token_endpoint_auth_method === self::AUTH_NONE;
    }

    /**
     * Revoked clients can neither start nor continue any flow.
     */
    public function isRevoked(): bool
    {
        $revoked = $this->attributes['revoked_at'] ?? null;

        return $revoked !== null && $revoked !== '';
    }

    /**
     * First-party clients skip the consent screen.
     */
    public function isFirstParty(): bool
    {
        return (bool) ($this->attributes['first_party'] ?? false);
    }

    /**
     * @return list<string>
     */
    public function redirectUris(): array
    {
        return self::decodeList($this->attributes['redirect_uris'] ?? null);
    }

    /**
     * @return list<string>
     */
    public function postLogoutRedirectUris(): array
    {
        return self::decodeList($this->attributes['post_logout_redirect_uris'] ?? null);
    }

    /**
     * @return list<string>
     */
    public function allowedScopes(): array
    {
        return self::decodeList($this->attributes['allowed_scopes'] ?? null);
    }

    /**
     * Exact (byte-for-byte) redirect URI comparison, as RFC 9700 requires.
     */
    public function hasRedirectUri(string $uri): bool
    {
        return in_array($uri, $this->redirectUris(), true);
    }

    /**
     * Exact post-logout redirect URI comparison.
     */
    public function hasPostLogoutRedirectUri(string $uri): bool
    {
        return in_array($uri, $this->postLogoutRedirectUris(), true);
    }

    /**
     * @return list<string>
     */
    private static function decodeList(mixed $json): array
    {
        if (! is_string($json) || $json === '') {
            return [];
        }

        $data = json_decode($json, true);
        if (! is_array($data)) {
            return [];
        }

        return array_values(array_filter($data, is_string(...)));
    }
}
