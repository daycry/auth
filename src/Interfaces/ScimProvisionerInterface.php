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

use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Exceptions\ScimException;

/**
 * SCIM 2.0 Users and Groups of one organization (`service('scimProvisioner')`).
 *
 * Every method is confined to the members of `$organization`. Implementations
 * must never modify, suspend or delete the global account of a user who is not
 * managed by that organization; they only change its membership. Methods
 * return SCIM resource arrays and throw ScimException for protocol errors.
 */
interface ScimProvisionerInterface
{
    /**
     * A copy bound to the authenticating token (recorded in the audit trail).
     */
    public function forToken(ScimToken $token): static;

    /**
     * @return array<string, mixed> ListResponse
     *
     * @throws ScimException
     */
    public function listUsers(Organization $organization, ?string $filter, int $startIndex, int $count): array;

    /**
     * @return array<string, mixed>
     *
     * @throws ScimException
     */
    public function getUser(Organization $organization, string $id): array;

    /**
     * @param array<string, mixed> $body
     *
     * @return array<string, mixed>
     *
     * @throws ScimException
     */
    public function createUser(Organization $organization, array $body): array;

    /**
     * @param array<string, mixed> $body
     *
     * @return array<string, mixed>
     *
     * @throws ScimException
     */
    public function replaceUser(Organization $organization, string $id, array $body): array;

    /**
     * @param array<string, mixed> $body PatchOp message
     *
     * @return array<string, mixed>
     *
     * @throws ScimException
     */
    public function patchUser(Organization $organization, string $id, array $body): array;

    /**
     * @throws ScimException
     */
    public function deleteUser(Organization $organization, string $id): void;

    /**
     * @return array<string, mixed> ListResponse
     *
     * @throws ScimException
     */
    public function listGroups(Organization $organization, ?string $filter, int $startIndex, int $count, bool $withMembers = true): array;

    /**
     * @return array<string, mixed>
     *
     * @throws ScimException
     */
    public function getGroup(Organization $organization, string $id, bool $withMembers = true): array;

    /**
     * @param array<string, mixed> $body PatchOp message
     *
     * @return array<string, mixed>
     *
     * @throws ScimException
     */
    public function patchGroup(Organization $organization, string $id, array $body): array;
}
