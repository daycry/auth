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

namespace Daycry\Auth\Traits;

use Daycry\Auth\Entities\HmacToken;
use Daycry\Auth\Interfaces\HmacTokenRepositoryInterface;

/**
 * HMAC-SHA256 request-signing keys of a user (see the `hmac` authenticator).
 *
 * Scope semantics are those of access tokens: `*` grants everything,
 * otherwise the scope must be listed.
 */
trait HasHmacTokens
{
    /**
     * The key that authenticated the current request, if any.
     */
    private ?HmacToken $currentHmacToken = null;

    /**
     * Returns `service('hmacTokenRepository')`.
     */
    private function hmacTokenRepository(): HmacTokenRepositoryInterface
    {
        return service('hmacTokenRepository');
    }

    /**
     * Creates a signing key. The returned entity exposes the public key id
     * (`keyId()` / `secret`) and, exactly once, the plain shared secret in
     * `raw_secret` — show both to the user now; the secret is stored
     * encrypted and is never returned again.
     *
     * @param list<string> $scopes Scopes the key grants
     */
    public function generateHmacToken(string $name, array $scopes = ['*']): HmacToken
    {
        return $this->hmacTokenRepository()->generateHmacToken($this, $name, $scopes);
    }

    /**
     * Active (not revoked) signing keys of this user.
     *
     * @return list<HmacToken>
     */
    public function hmacTokens(): array
    {
        return $this->hmacTokenRepository()->getHmacTokens($this);
    }

    /**
     * An active key of this user by its public key id.
     */
    public function getHmacToken(?string $keyId): ?HmacToken
    {
        if ($keyId === null || $keyId === '') {
            return null;
        }

        return $this->hmacTokenRepository()->getHmacToken($this, $keyId);
    }

    /**
     * An active key of this user by identity id.
     */
    public function getHmacTokenById(int $id): ?HmacToken
    {
        return $this->hmacTokenRepository()->getHmacTokenById($id, $this);
    }

    /**
     * Soft-revokes one key (by key id).
     */
    public function revokeHmacToken(string $keyId): void
    {
        $this->hmacTokenRepository()->softRevokeHmacToken($this, $keyId);
    }

    /**
     * Soft-revokes every key of this user.
     */
    public function revokeAllHmacTokens(): void
    {
        $this->hmacTokenRepository()->softRevokeAllHmacTokens($this);
    }

    /**
     * Whether the key that signed the current request grants $scope
     * (false when the request was not HMAC-authenticated).
     */
    public function hmacTokenCan(string $scope): bool
    {
        return $this->currentHmacToken instanceof HmacToken && $this->currentHmacToken->can($scope);
    }

    /**
     * Whether the key that signed the current request does NOT grant $scope
     * (true when the request was not HMAC-authenticated).
     */
    public function hmacTokenCant(string $scope): bool
    {
        return ! $this->hmacTokenCan($scope);
    }

    /**
     * The key that authenticated the current request.
     */
    public function currentHmacToken(): ?HmacToken
    {
        return $this->currentHmacToken;
    }

    /**
     * Binds the key that authenticated the current request.
     */
    public function setHmacToken(?HmacToken $token): self
    {
        $this->currentHmacToken = $token;

        return $this;
    }
}
