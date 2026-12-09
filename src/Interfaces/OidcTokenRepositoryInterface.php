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

use Daycry\Auth\Entities\OidcAuthorizationCode;
use Daycry\Auth\Entities\OidcRefreshToken;

/**
 * Storage of OpenID Connect authorization codes and refresh tokens
 * (`service('oidcTokenRepository')`). Raw codes and tokens are returned once
 * and stored only as SHA-256 hashes.
 */
interface OidcTokenRepositoryInterface
{
    /**
     * Stores a new authorization code and returns its raw value.
     *
     * @param list<string> $scopes
     * @param list<string> $amr
     */
    public function createAuthorizationCode(
        int $clientId,
        int $userId,
        string $redirectUri,
        array $scopes,
        ?string $nonce,
        ?string $codeChallenge,
        ?int $authTime,
        array $amr,
        int $lifetime,
    ): string;

    /**
     * Finds a code by its raw value (used or not, expired or not).
     */
    public function findAuthorizationCode(string $rawCode): ?OidcAuthorizationCode;

    /**
     * Atomically marks the code as used and records what the exchange is
     * about to issue (so a replay can revoke it). Returns true only for the
     * single caller that won the exchange; false means it was already used.
     */
    public function markAuthorizationCodeUsed(int $codeId, ?string $refreshFamily, string $accessTokenJti): bool;

    /**
     * Starts a refresh-token family (or the given one) and returns the raw
     * token with its family identifier.
     *
     * @param list<string> $scopes
     * @param list<string> $amr
     *
     * @return array{token: string, family: string}
     */
    public function createRefreshToken(
        int $clientId,
        int $userId,
        array $scopes,
        ?int $authTime,
        array $amr,
        int $lifetime,
        int $familyLifetime,
        ?string $family = null,
    ): array;

    /**
     * Finds a refresh token by its raw value (revoked or not).
     */
    public function findRefreshToken(string $rawToken): ?OidcRefreshToken;

    /**
     * Atomically consumes `$current` and issues its successor in the same
     * family (never outliving the family). Returns the new raw token, or null
     * when `$current` was consumed concurrently (the caller treats that as reuse).
     */
    public function rotateRefreshToken(OidcRefreshToken $current, int $lifetime): ?string;

    /**
     * Revokes every token of a family. Returns how many were revoked.
     */
    public function revokeRefreshFamily(string $family): int;

    /**
     * Revokes a user's refresh tokens, for one client or (null) all clients.
     */
    public function revokeForUser(int $userId, ?int $clientId = null): int;

    /**
     * Revokes every refresh token issued to a client.
     */
    public function revokeForClient(int $clientId): int;

    /**
     * Deletes all codes and refresh tokens of a user (account erasure).
     */
    public function deleteForUser(int $userId): void;

    /**
     * Deletes expired codes and expired refresh tokens. Returns the count.
     */
    public function purgeExpired(): int;
}
