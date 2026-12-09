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

use Daycry\Auth\Entities\ScimToken;

/**
 * SCIM bearer tokens (`service('scimTokenRepository')`). Tokens are random,
 * stored only as SHA-256 hashes, shown once, and scoped to one organization.
 */
interface ScimTokenRepositoryInterface
{
    /**
     * Issues a token for the organization.
     *
     * @param int|null $lifetime Seconds until expiry; null or 0 = no expiry.
     *
     * @return array{token: ScimToken, raw: string}
     */
    public function issue(int $organizationId, ?string $name = null, ?int $lifetime = null): array;

    /**
     * The usable token (not revoked, not expired, organization not deleted)
     * matching the raw bearer value, or null.
     */
    public function findUsable(string $raw): ?ScimToken;

    /**
     * @return list<ScimToken>
     */
    public function forOrganization(int $organizationId): array;

    /**
     * Revokes a token of the organization by uuid. False when not found.
     */
    public function revoke(int $organizationId, string $uuid): bool;

    /**
     * Records a use (throttled).
     */
    public function touch(ScimToken $token): void;
}
