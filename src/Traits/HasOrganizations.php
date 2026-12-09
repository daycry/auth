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

use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;

/**
 * Organization membership helpers mixed into the User entity. While
 * `AuthOrganizations::$enabled` is false they report no membership without
 * querying the database.
 *
 * An organization may be given as an entity, its id, its uuid or its slug.
 */
trait HasOrganizations
{
    /**
     * Organizations the user is an active member of.
     *
     * @return list<Organization>
     */
    public function organizations(): array
    {
        if (! $this->organizationsEnabled() || $this->id === null) {
            return [];
        }

        return $this->organizationRepository()->forUser((int) $this->id);
    }

    /**
     * The user's membership (any status), or null.
     */
    public function organizationMembership(int|Organization|string $organization): ?OrganizationMembership
    {
        if (! $this->organizationsEnabled() || $this->id === null) {
            return null;
        }

        $organization = $this->resolveOrganization($organization);

        return $organization instanceof Organization
            ? $this->organizationRepository()->membership($organization->id, (int) $this->id)
            : null;
    }

    /**
     * The user's role in an organization (active memberships only).
     */
    public function organizationRole(int|Organization|string $organization): ?string
    {
        $membership = $this->organizationMembership($organization);

        return $membership instanceof OrganizationMembership && $membership->isActive() ? $membership->role : null;
    }

    /**
     * Whether the user is an active member of the organization.
     */
    public function belongsToOrganization(int|Organization|string $organization): bool
    {
        return $this->organizationRole($organization) !== null;
    }

    /**
     * Whether the user's organization role grants at least one of the
     * permissions (`members.invite`, ...). Independent of the global RBAC.
     */
    public function canInOrganization(int|Organization|string $organization, string ...$permissions): bool
    {
        $role = $this->organizationRole($organization);

        return $role !== null && $permissions !== [] && (new OrganizationRoles())->allows($role, ...$permissions);
    }

    private function organizationsEnabled(): bool
    {
        return (bool) (setting('AuthOrganizations.enabled') ?? false);
    }

    private function organizationRepository(): OrganizationRepositoryInterface
    {
        return service('organizationRepository');
    }

    private function resolveOrganization(int|Organization|string $organization): ?Organization
    {
        if ($organization instanceof Organization) {
            return $organization;
        }

        return is_int($organization)
            ? $this->organizationRepository()->findById($organization)
            : $this->organizationRepository()->findByIdentifier($organization);
    }
}
