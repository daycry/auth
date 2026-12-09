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

use Daycry\Auth\Entities\HmacToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\SecurityException;

/**
 * Persistence of HMAC-SHA256 request-signing keys
 * (`service('hmacTokenRepository')`).
 */
interface HmacTokenRepositoryInterface
{
    /**
     * Creates a key for $user. The returned entity carries `raw_secret`
     * (the plain shared secret) exactly once; only its encrypted form is stored.
     *
     * @param list<string> $scopes Scopes the key grants (`*` = all)
     */
    public function generateHmacToken(User $user, string $name, array $scopes = ['*']): HmacToken;

    /**
     * Finds an active (not revoked) key by its public key id, with its owner
     * pre-loaded; null for unknown/revoked keys or a deleted owner.
     */
    public function findActiveByKeyId(string $keyId): ?HmacToken;

    /**
     * Decrypts the stored shared secret of $token.
     *
     * @throws SecurityException When it cannot be decrypted
     */
    public function decryptSecret(HmacToken $token): string;

    /**
     * Records a use, throttled by `AuthSecurity::$tokenLastUsedThrottle`.
     */
    public function touch(HmacToken $token): void;

    /**
     * Active keys of $user (secrets never decrypted).
     *
     * @return list<HmacToken>
     */
    public function getHmacTokens(User $user): array;

    /**
     * An active key of $user by key id.
     */
    public function getHmacToken(User $user, string $keyId): ?HmacToken;

    /**
     * An active key of $user by identity id.
     */
    public function getHmacTokenById(int|string $id, User $user): ?HmacToken;

    /**
     * Soft-revokes one key of $user (by key id).
     */
    public function softRevokeHmacToken(User $user, string $keyId): void;

    /**
     * Soft-revokes every key of $user.
     */
    public function softRevokeAllHmacTokens(User $user): void;

    /**
     * Re-encrypts the stored secret of every active key with the current
     * encryption key (after moving the old key to `Encryption::$previousKeys`).
     *
     * @return int Number of keys re-encrypted
     */
    public function reencryptSecrets(): int;
}
