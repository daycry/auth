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
use Daycry\Auth\Entities\OrganizationInvitation;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\OrganizationException;

/**
 * Organizations, memberships and invitations persistence
 * (`service('organizationRepository')`).
 *
 * Implementations must keep the invariants: a role is always a configured
 * role, an organization never loses its last active owner, invitation tokens
 * are stored hashed and are single use, and every mutation is audited.
 * `$actorId` is the user performing the change (null for CLI/system), used
 * for the owner guard and the audit trail.
 */
interface OrganizationRepositoryInterface
{
    public function findById(int $id): ?Organization;

    /**
     * Finds by uuid or slug.
     */
    public function findByIdentifier(string $identifier): ?Organization;

    /**
     * @param array<string, mixed> $data `name` (required), `slug` (optional, derived from
     *                                   the name when empty) and `settings` (array|null).
     *
     * @throws OrganizationException On invalid input or a taken slug.
     */
    public function create(array $data, ?User $owner = null, ?int $actorId = null): Organization;

    /**
     * @param array<string, mixed> $data Any of `name`, `slug`, `settings` (array|null).
     *
     * @throws OrganizationException
     */
    public function update(Organization $organization, array $data, ?int $actorId = null): Organization;

    /**
     * Soft-deletes the organization (memberships stop counting; the slug stays reserved).
     */
    public function delete(Organization $organization, ?int $actorId = null): void;

    /**
     * Organizations the user is an active member of.
     *
     * @return list<Organization>
     */
    public function forUser(int $userId): array;

    /**
     * Number of (non-deleted) organizations the user currently owns.
     */
    public function countOwnedBy(int $userId): int;

    public function membership(int $organizationId, int $userId): ?OrganizationMembership;

    /**
     * @return list<OrganizationMembership>
     */
    public function members(int $organizationId, int $limit = 100, int $offset = 0): array;

    public function countMembers(int $organizationId): int;

    /**
     * @param array{managed?: bool, managed_source?: string|null, external_id?: string|null, profile?: array<string, mixed>|null, status?: string} $options
     *
     * @throws OrganizationException
     */
    public function addMember(int $organizationId, int $userId, string $role, array $options = [], ?int $actorId = null): OrganizationMembership;

    /**
     * @throws OrganizationException
     */
    public function setRole(int $organizationId, int $userId, string $role, ?int $actorId = null): OrganizationMembership;

    /**
     * @throws OrganizationException
     */
    public function setStatus(int $organizationId, int $userId, string $status, ?int $actorId = null): OrganizationMembership;

    /**
     * Updates the organization-scoped attributes of a membership
     * (`external_id`, `profile`). Never touches the global account.
     *
     * @param array<string, mixed> $data `external_id` (string|null) and/or `profile` (array|null).
     *
     * @throws OrganizationException
     */
    public function updateMembership(int $organizationId, int $userId, array $data): OrganizationMembership;

    /**
     * @throws OrganizationException
     */
    public function removeMember(int $organizationId, int $userId, ?int $actorId = null): void;

    public function countOwners(int $organizationId): int;

    /**
     * Creates (or replaces) the pending invitation for an e-mail.
     *
     * @return array{invitation: OrganizationInvitation, token: string} The raw token is returned once and never stored.
     *
     * @throws OrganizationException
     */
    public function createInvitation(int $organizationId, string $email, string $role, ?int $actorId = null): array;

    /**
     * A pending (not accepted, not revoked, not expired) invitation by raw token.
     */
    public function findPendingInvitation(string $rawToken): ?OrganizationInvitation;

    /**
     * @return list<OrganizationInvitation>
     */
    public function pendingInvitations(int $organizationId): array;

    /**
     * Accepts a pending invitation for the user (whose e-mail must match).
     * Single use: a concurrent second acceptance fails.
     *
     * @throws OrganizationException
     */
    public function acceptInvitation(string $rawToken, User $user): OrganizationMembership;

    /**
     * @throws OrganizationException
     */
    public function revokeInvitation(int $organizationId, string $uuid, ?int $actorId = null): void;

    /**
     * Every membership of the user (any status), for data export.
     *
     * @return list<OrganizationMembership>
     */
    public function membershipsForUser(int $userId): array;

    /**
     * GDPR erasure: removes the user's memberships and the invitations sent to
     * their e-mail. Refuses when the user is the last owner of an
     * organization that still has other members; an organization left with
     * no member at all is soft-deleted.
     *
     * @throws OrganizationException
     */
    public function eraseUser(int $userId, ?string $email): void;
}
