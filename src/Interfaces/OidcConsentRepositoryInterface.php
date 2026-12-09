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

use Daycry\Auth\Entities\OidcConsent;

/**
 * Storage of the consents users grant to OpenID Connect clients
 * (`service('oidcConsentRepository')`).
 */
interface OidcConsentRepositoryInterface
{
    /**
     * The active (not revoked) consent of a user for a client.
     */
    public function findActive(int $userId, int $clientId): ?OidcConsent;

    /**
     * Records consent for the given scopes, merged with any active grant.
     *
     * @param list<string> $scopes
     */
    public function grant(int $userId, int $clientId, array $scopes): void;

    /**
     * Revokes the user's consent for a client. False when there was none.
     */
    public function revoke(int $userId, int $clientId): bool;

    /**
     * Active consents of a user, with `client_id` and `client_name` joined,
     * for clients that are not revoked.
     *
     * @return list<OidcConsent>
     */
    public function activeForUser(int $userId): array;

    /**
     * Revokes every consent granted to a client.
     */
    public function revokeForClient(int $clientId): int;

    /**
     * Deletes every consent of a user (account erasure).
     */
    public function deleteForUser(int $userId): void;
}
