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

namespace Daycry\Auth\Models;

use CodeIgniter\Database\BaseConnection;
use CodeIgniter\Database\Exceptions\DatabaseException as FrameworkDatabaseException;
use CodeIgniter\Events\Events;
use CodeIgniter\I18n\Time;
use Config\Database;
use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationInvitation;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Exceptions\OrganizationException;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Throwable;

/**
 * Default organization persistence. Membership mutations that could remove the
 * last owner first lock the organization row (an UPDATE), so two concurrent
 * demotions are serialized and the owner count is read after the other
 * transaction committed.
 */
class OrganizationRepository implements OrganizationRepositoryInterface
{
    public const AUDIT_CREATED             = 'organization.created';
    public const AUDIT_UPDATED             = 'organization.updated';
    public const AUDIT_DELETED             = 'organization.deleted';
    public const AUDIT_MEMBER_ADDED        = 'organization.member_added';
    public const AUDIT_MEMBER_REMOVED      = 'organization.member_removed';
    public const AUDIT_ROLE_CHANGED        = 'organization.role_changed';
    public const AUDIT_STATUS_CHANGED      = 'organization.member_status_changed';
    public const AUDIT_INVITATION_SENT     = 'organization.invitation_sent';
    public const AUDIT_INVITATION_ACCEPTED = 'organization.invitation_accepted';
    public const AUDIT_INVITATION_REVOKED  = 'organization.invitation_revoked';
    private const SLUG_PATTERN             = '/^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$/';
    private const UUID_PATTERN             = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';

    public function __construct(protected ?OrganizationRoles $roles = null)
    {
    }

    protected function roles(): OrganizationRoles
    {
        return $this->roles ??= new OrganizationRoles();
    }

    protected function organizations(): OrganizationModel
    {
        /** @var OrganizationModel */
        return model(OrganizationModel::class);
    }

    protected function memberships(): OrganizationMemberModel
    {
        /** @var OrganizationMemberModel */
        return model(OrganizationMemberModel::class);
    }

    protected function invitations(): OrganizationInvitationModel
    {
        /** @var OrganizationInvitationModel */
        return model(OrganizationInvitationModel::class);
    }

    protected function db(): BaseConnection
    {
        /** @var BaseConnection */
        return Database::connect(setting('Auth.DBGroup'));
    }

    public function findById(int $id): ?Organization
    {
        /** @var Organization|null */
        return $this->organizations()->find($id);
    }

    public function findByIdentifier(string $identifier): ?Organization
    {
        $identifier = trim($identifier);
        if ($identifier === '' || strlen($identifier) > 100) {
            return null;
        }

        $column = preg_match(self::UUID_PATTERN, $identifier) === 1 ? 'uuid' : 'slug';

        /** @var Organization|null */
        return $this->organizations()->where($column, strtolower($identifier))->first();
    }

    public function create(array $data, ?User $owner = null, ?int $actorId = null): Organization
    {
        $name = $this->validName($data['name'] ?? null);
        $slug = isset($data['slug']) && $data['slug'] !== '' ? $this->validSlug((string) $data['slug']) : $this->uniqueSlugFrom($name);

        if ($this->slugExists($slug)) {
            throw OrganizationException::slugTaken();
        }

        $db = $this->db();
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            $id = $this->organizations()->insert([
                'name'     => $name,
                'slug'     => $slug,
                'settings' => $this->encodeSettings($data['settings'] ?? null),
            ]);
            if ($owner instanceof User) {
                $this->insertMembership((int) $id, (int) $owner->id, OrganizationRoles::OWNER, []);
            }
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (DatabaseException|FrameworkDatabaseException $e) {
            $db->transRollback();

            throw $this->slugExists($slug) ? OrganizationException::slugTaken() : $e;
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        $organization = $this->findById((int) $id) ?? throw OrganizationException::notMember();

        $this->audit(self::AUDIT_CREATED, $owner instanceof User ? (int) $owner->id : null, $organization, [], $actorId);
        Events::trigger('organization-created', $organization, $owner);
        if ($owner instanceof User) {
            Events::trigger('organization-member-added', $organization, (int) $owner->id, OrganizationRoles::OWNER);
        }

        return $organization;
    }

    public function update(Organization $organization, array $data, ?int $actorId = null): Organization
    {
        $changes = [];
        if (array_key_exists('name', $data)) {
            $changes['name'] = $this->validName($data['name']);
        }
        if (array_key_exists('slug', $data)) {
            $slug = $this->validSlug((string) $data['slug']);
            if ($slug !== $organization->slug) {
                if ($this->slugExists($slug)) {
                    throw OrganizationException::slugTaken();
                }
                $changes['slug'] = $slug;
            }
        }
        if (array_key_exists('settings', $data)) {
            if ($data['settings'] !== null && ! is_array($data['settings'])) {
                throw OrganizationException::invalidInput();
            }
            $changes['settings'] = $this->encodeSettings($data['settings']);
        }

        if ($changes !== []) {
            try {
                $this->organizations()->update($organization->id, $changes);
            } catch (DatabaseException|FrameworkDatabaseException $e) {
                if (isset($changes['slug']) && $this->slugExists($changes['slug'])) {
                    throw OrganizationException::slugTaken();
                }

                throw $e;
            }
            $this->audit(self::AUDIT_UPDATED, null, $organization, ['fields' => array_keys($changes)], $actorId);
        }

        return $this->findById((int) $organization->id) ?? throw OrganizationException::notMember();
    }

    public function delete(Organization $organization, ?int $actorId = null): void
    {
        $this->organizations()->delete($organization->id);
        $this->audit(self::AUDIT_DELETED, null, $organization, [], $actorId);
        Events::trigger('organization-deleted', $organization);
    }

    public function forUser(int $userId): array
    {
        $tables = setting('Auth.tables');

        /** @var list<Organization> */
        return $this->organizations()
            ->select($tables['organizations'] . '.*')
            ->join($tables['organization_users'], $tables['organization_users'] . '.organization_id = ' . $tables['organizations'] . '.id')
            ->where($tables['organization_users'] . '.user_id', $userId)
            ->where($tables['organization_users'] . '.status', OrganizationMembership::STATUS_ACTIVE)
            ->orderBy($tables['organizations'] . '.name', 'ASC')
            ->findAll();
    }

    public function countOwnedBy(int $userId): int
    {
        $tables = setting('Auth.tables');

        return $this->organizations()
            ->join($tables['organization_users'], $tables['organization_users'] . '.organization_id = ' . $tables['organizations'] . '.id')
            ->where($tables['organization_users'] . '.user_id', $userId)
            ->where($tables['organization_users'] . '.role', OrganizationRoles::OWNER)
            ->countAllResults();
    }

    public function membership(int $organizationId, int $userId): ?OrganizationMembership
    {
        /** @var OrganizationMembership|null */
        return $this->memberships()
            ->where('organization_id', $organizationId)
            ->where('user_id', $userId)
            ->first();
    }

    public function members(int $organizationId, int $limit = 100, int $offset = 0): array
    {
        /** @var list<OrganizationMembership> */
        return $this->memberships()
            ->where('organization_id', $organizationId)
            ->orderBy('id', 'ASC')
            ->findAll(max(1, min(1000, $limit)), max(0, $offset));
    }

    public function countMembers(int $organizationId): int
    {
        return $this->memberships()->where('organization_id', $organizationId)->countAllResults();
    }

    public function addMember(int $organizationId, int $userId, string $role, array $options = [], ?int $actorId = null): OrganizationMembership
    {
        $organization = $this->requireOrganization($organizationId);
        $role         = $this->roles()->normalize($role) ?? throw OrganizationException::unknownRole($role);
        $this->assertOwnerGuard($organizationId, $actorId, $role === OrganizationRoles::OWNER);

        if ($this->membership($organizationId, $userId) instanceof OrganizationMembership) {
            throw OrganizationException::alreadyMember();
        }

        try {
            $this->insertMembership($organizationId, $userId, $role, $options);
        } catch (DatabaseException|FrameworkDatabaseException $e) {
            // A concurrent request inserted the same membership first.
            throw $this->membershipExists($organizationId, $userId) ? OrganizationException::alreadyMember() : $e;
        }

        $this->audit(self::AUDIT_MEMBER_ADDED, $userId, $organization, ['role' => $role, 'source' => $options['managed_source'] ?? null], $actorId);
        Events::trigger('organization-member-added', $organization, $userId, $role);

        return $this->membership($organizationId, $userId) ?? throw OrganizationException::notMember();
    }

    public function setRole(int $organizationId, int $userId, string $role, ?int $actorId = null): OrganizationMembership
    {
        $organization = $this->requireOrganization($organizationId);
        $role         = $this->roles()->normalize($role) ?? throw OrganizationException::unknownRole($role);

        $previous = $this->guardedChange($organizationId, $userId, $actorId, $role === OrganizationRoles::OWNER, static fn (OrganizationMembership $m): bool => $m->role === OrganizationRoles::OWNER && $role !== OrganizationRoles::OWNER && $m->isActive(), ['role' => $role]);

        if ($previous->role !== $role) {
            $this->audit(self::AUDIT_ROLE_CHANGED, $userId, $organization, ['from' => $previous->role, 'to' => $role], $actorId);
            Events::trigger('organization-member-role-changed', $organization, $userId, $previous->role, $role);
        }

        return $this->membership($organizationId, $userId) ?? throw OrganizationException::notMember();
    }

    public function setStatus(int $organizationId, int $userId, string $status, ?int $actorId = null): OrganizationMembership
    {
        if (! in_array($status, [OrganizationMembership::STATUS_ACTIVE, OrganizationMembership::STATUS_SUSPENDED], true)) {
            throw OrganizationException::invalidInput();
        }
        $organization = $this->requireOrganization($organizationId);

        $previous = $this->guardedChange($organizationId, $userId, $actorId, false, static fn (OrganizationMembership $m): bool => $m->role === OrganizationRoles::OWNER && $m->isActive() && $status !== OrganizationMembership::STATUS_ACTIVE, ['status' => $status]);

        if ($previous->status !== $status) {
            $this->audit(self::AUDIT_STATUS_CHANGED, $userId, $organization, ['from' => $previous->status, 'to' => $status], $actorId);
            Events::trigger('organization-member-status-changed', $organization, $userId, $status);
        }

        return $this->membership($organizationId, $userId) ?? throw OrganizationException::notMember();
    }

    public function updateMembership(int $organizationId, int $userId, array $data): OrganizationMembership
    {
        $changes = [];
        if (array_key_exists('external_id', $data)) {
            $external = $data['external_id'];
            if ($external !== null && (! is_string($external) || strlen($external) > 255)) {
                throw OrganizationException::invalidInput();
            }
            $changes['external_id'] = $external === '' ? null : $external;
        }
        if (array_key_exists('profile', $data)) {
            $changes['profile'] = $this->encodeSettings($data['profile']);
        }

        $membership = $this->membership($organizationId, $userId) ?? throw OrganizationException::notMember();
        if ($changes === []) {
            return $membership;
        }

        $this->memberships()->update($membership->id, $changes);
        $fresh = $this->memberships()->find($membership->id);
        if (! $fresh instanceof OrganizationMembership) {
            throw OrganizationException::notMember();
        }

        return $fresh;
    }

    public function removeMember(int $organizationId, int $userId, ?int $actorId = null): void
    {
        $organization = $this->requireOrganization($organizationId);
        $db           = $this->db();
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            $this->lockOrganization($organizationId);
            $membership = $this->membership($organizationId, $userId) ?? throw OrganizationException::notMember();
            if ($membership->role === OrganizationRoles::OWNER) {
                $this->assertOwnerGuard($organizationId, $actorId === $userId ? null : $actorId, true);
                if ($membership->isActive() && $this->countOwners($organizationId) <= 1) {
                    throw OrganizationException::lastOwner();
                }
            }
            $this->memberships()->delete($membership->id);
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        $this->audit(self::AUDIT_MEMBER_REMOVED, $userId, $organization, ['role' => $membership->role], $actorId);
        Events::trigger('organization-member-removed', $organization, $userId);
    }

    /**
     * Fresh existence check (used after a failed insert).
     */
    protected function membershipExists(int $organizationId, int $userId): bool
    {
        return $this->memberships()
            ->where('organization_id', $organizationId)
            ->where('user_id', $userId)
            ->countAllResults() > 0;
    }

    public function countOwners(int $organizationId): int
    {
        return $this->memberships()
            ->where('organization_id', $organizationId)
            ->where('role', OrganizationRoles::OWNER)
            ->where('status', OrganizationMembership::STATUS_ACTIVE)
            ->countAllResults();
    }

    public function createInvitation(int $organizationId, string $email, string $role, ?int $actorId = null): array
    {
        $organization = $this->requireOrganization($organizationId);
        $email        = strtolower(trim($email));
        if ($email === '' || strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw OrganizationException::invalidInput();
        }
        $role = $this->roles()->normalize($role) ?? throw OrganizationException::unknownRole($role);
        $this->assertOwnerGuard($organizationId, $actorId, $role === OrganizationRoles::OWNER);

        $existing = auth()->getProvider()->findByCredentials(['email' => $email]);
        if ($existing instanceof User && $this->membership($organizationId, (int) $existing->id) instanceof OrganizationMembership) {
            throw OrganizationException::alreadyMember();
        }

        $max = (int) (setting('AuthOrganizations.maxPendingInvitations') ?? 0);
        if ($max > 0 && $this->pendingQuery($organizationId)->where('email !=', $email)->countAllResults() >= $max) {
            throw OrganizationException::limitReached('invitationLimit');
        }

        $token    = bin2hex(random_bytes(32));
        $lifetime = max(60, (int) (setting('AuthOrganizations.invitationLifetime') ?? WEEK));

        $db = $this->db();
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            // A new invitation replaces the previous pending one for the address.
            $this->invitations()->builder()
                ->where('organization_id', $organizationId)
                ->where('email', $email)
                ->where('accepted_at')
                ->where('revoked_at')
                ->update(['revoked_at' => Time::now()->toDateTimeString()]);

            $id = $this->invitations()->insert([
                'organization_id' => $organizationId,
                'email'           => $email,
                'role'            => $role,
                'token'           => hash('sha256', $token),
                'invited_by'      => $actorId,
                'expires_at'      => Time::now()->addSeconds($lifetime)->toDateTimeString(),
            ]);
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        /** @var OrganizationInvitation $invitation */
        $invitation = $this->invitations()->find($id);

        $this->audit(self::AUDIT_INVITATION_SENT, null, $organization, ['invitation' => $invitation->uuid, 'role' => $role], $actorId);

        return ['invitation' => $invitation, 'token' => $token];
    }

    public function findPendingInvitation(string $rawToken): ?OrganizationInvitation
    {
        if (preg_match('/^[0-9a-f]{64}$/', $rawToken) !== 1) {
            return null;
        }

        /** @var OrganizationInvitation|null $invitation */
        $invitation = $this->invitations()->where('token', hash('sha256', $rawToken))->first();

        if (! $invitation instanceof OrganizationInvitation || ! $invitation->isPending()) {
            return null;
        }

        return $this->findById($invitation->organization_id) instanceof Organization ? $invitation : null;
    }

    public function pendingInvitations(int $organizationId): array
    {
        /** @var list<OrganizationInvitation> */
        return $this->pendingQuery($organizationId)->orderBy('id', 'ASC')->findAll(1000);
    }

    public function acceptInvitation(string $rawToken, User $user): OrganizationMembership
    {
        $invitation = $this->findPendingInvitation($rawToken) ?? throw OrganizationException::invitationInvalid();
        $email      = strtolower((string) $user->getEmail());
        if ($email === '' || ! hash_equals($invitation->email, $email)) {
            throw OrganizationException::invitationMismatch();
        }

        $organization = $this->requireOrganization($invitation->organization_id);
        $db           = $this->db();
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            // Single use: only one request can flip accepted_at.
            $this->invitations()->builder()
                ->where('id', $invitation->id)
                ->where('accepted_at')
                ->where('revoked_at')
                ->update(['accepted_at' => Time::now()->toDateTimeString(), 'accepted_by' => $user->id]);
            if ($db->affectedRows() !== 1) {
                throw OrganizationException::invitationInvalid();
            }

            $existing = $this->membership($organization->id, (int) $user->id);
            if (! $existing instanceof OrganizationMembership) {
                $this->insertMembership($organization->id, (int) $user->id, $invitation->role, []);
            }
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        $this->audit(self::AUDIT_INVITATION_ACCEPTED, (int) $user->id, $organization, ['invitation' => $invitation->uuid, 'role' => $invitation->role], (int) $user->id);
        if (! $existing instanceof OrganizationMembership) {
            $this->audit(self::AUDIT_MEMBER_ADDED, (int) $user->id, $organization, ['role' => $invitation->role, 'source' => 'invitation'], (int) $user->id);
            Events::trigger('organization-member-added', $organization, (int) $user->id, $invitation->role);
        }
        Events::trigger('organization-invitation-accepted', $organization, $user, $invitation);

        return $this->membership($organization->id, (int) $user->id) ?? throw OrganizationException::notMember();
    }

    public function revokeInvitation(int $organizationId, string $uuid, ?int $actorId = null): void
    {
        $organization = $this->requireOrganization($organizationId);

        /** @var OrganizationInvitation|null $invitation */
        $invitation = $this->pendingQuery($organizationId)->where('uuid', $uuid)->first();
        if (! $invitation instanceof OrganizationInvitation) {
            throw OrganizationException::invitationInvalid();
        }
        $this->assertOwnerGuard($organizationId, $actorId, $invitation->role === OrganizationRoles::OWNER);

        $this->invitations()->update($invitation->id, ['revoked_at' => Time::now()->toDateTimeString()]);
        $this->audit(self::AUDIT_INVITATION_REVOKED, null, $organization, ['invitation' => $invitation->uuid], $actorId);
    }

    public function membershipsForUser(int $userId): array
    {
        /** @var list<OrganizationMembership> */
        return $this->memberships()->where('user_id', $userId)->orderBy('id', 'ASC')->findAll(1000);
    }

    public function eraseUser(int $userId, ?string $email): void
    {
        $db = $this->db();
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            foreach ($this->membershipsForUser($userId) as $membership) {
                $this->lockOrganization($membership->organization_id);
                $others = $this->memberships()
                    ->where('organization_id', $membership->organization_id)
                    ->where('user_id !=', $userId)
                    ->countAllResults();
                if ($others === 0) {
                    // Nobody left: the organization goes with its only member.
                    $this->organizations()->delete($membership->organization_id);
                } elseif ($membership->role === OrganizationRoles::OWNER && $membership->isActive() && $this->countOwners($membership->organization_id) <= 1) {
                    throw OrganizationException::lastOwner();
                }
            }

            $this->memberships()->where('user_id', $userId)->delete();

            $email = strtolower(trim((string) $email));
            if ($email !== '') {
                $this->invitations()->where('email', $email)->delete();
            }
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }
    }

    /**
     * Applies a membership change that may affect ownership, serialized on
     * the organization row and refused when it would leave no active owner.
     *
     * @param callable(OrganizationMembership): bool $losesOwner Whether the change removes an active owner.
     * @param array<string, mixed>                   $changes
     *
     * @return OrganizationMembership The membership before the change.
     */
    protected function guardedChange(int $organizationId, int $userId, ?int $actorId, bool $grantsOwner, callable $losesOwner, array $changes): OrganizationMembership
    {
        $db = $this->db();
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            $this->lockOrganization($organizationId);
            $membership = $this->membership($organizationId, $userId) ?? throw OrganizationException::notMember();
            $this->assertOwnerGuard($organizationId, $actorId, $grantsOwner || $membership->role === OrganizationRoles::OWNER);
            if ($losesOwner($membership) && $this->countOwners($organizationId) <= 1) {
                throw OrganizationException::lastOwner();
            }
            $this->memberships()->update($membership->id, $changes);
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        return $membership;
    }

    /**
     * Only an active owner may grant or take away the owner role. A null actor
     * (CLI, system integration) is trusted.
     *
     * @throws OrganizationException
     */
    protected function assertOwnerGuard(int $organizationId, ?int $actorId, bool $ownerInvolved): void
    {
        if (! $ownerInvolved || $actorId === null) {
            return;
        }

        $actor = $this->membership($organizationId, $actorId);
        if (! $actor instanceof OrganizationMembership || ! $actor->isActive() || $actor->role !== OrganizationRoles::OWNER) {
            throw OrganizationException::ownerRequired();
        }
    }

    /**
     * Takes a write lock on the organization row for the current transaction.
     */
    protected function lockOrganization(int $organizationId): void
    {
        $this->organizations()->builder()
            ->where('id', $organizationId)
            ->update(['updated_at' => Time::now()->toDateTimeString()]);
    }

    /**
     * @param array{managed?: bool, managed_source?: string|null, external_id?: string|null, profile?: array<string, mixed>|null, status?: string} $options
     */
    protected function insertMembership(int $organizationId, int $userId, string $role, array $options): void
    {
        $status = $options['status'] ?? OrganizationMembership::STATUS_ACTIVE;
        if (! in_array($status, [OrganizationMembership::STATUS_ACTIVE, OrganizationMembership::STATUS_SUSPENDED], true)) {
            throw OrganizationException::invalidInput();
        }
        $source = $options['managed_source'] ?? null;
        if ($source !== null && ! in_array($source, [OrganizationMembership::SOURCE_SCIM, OrganizationMembership::SOURCE_SSO], true)) {
            throw OrganizationException::invalidInput();
        }

        $this->memberships()->insert([
            'organization_id' => $organizationId,
            'user_id'         => $userId,
            'role'            => $role,
            'status'          => $status,
            'managed'         => ! empty($options['managed']) ? 1 : 0,
            'managed_source'  => ! empty($options['managed']) ? $source : null,
            'external_id'     => $options['external_id'] ?? null,
            'profile'         => $this->encodeSettings($options['profile'] ?? null),
        ]);
    }

    protected function requireOrganization(int $organizationId): Organization
    {
        return $this->findById($organizationId) ?? throw OrganizationException::notMember();
    }

    /**
     * Query of pending invitations of an organization.
     */
    protected function pendingQuery(int $organizationId): OrganizationInvitationModel
    {
        return $this->invitations()
            ->where('organization_id', $organizationId)
            ->where('accepted_at')
            ->where('revoked_at')
            ->where('expires_at >', Time::now()->toDateTimeString());
    }

    /**
     * @throws OrganizationException
     */
    protected function validName(mixed $name): string
    {
        if (! is_string($name)) {
            throw OrganizationException::invalidInput();
        }
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 255 || preg_match('/[\x00-\x1F\x7F]/u', $name) !== 0) {
            throw OrganizationException::invalidInput();
        }

        return $name;
    }

    /**
     * @throws OrganizationException
     */
    protected function validSlug(string $slug): string
    {
        $slug = strtolower(trim($slug));
        if (preg_match(self::SLUG_PATTERN, $slug) !== 1 || preg_match(self::UUID_PATTERN, $slug) === 1) {
            throw OrganizationException::invalidInput();
        }

        return $slug;
    }

    /**
     * A free slug derived from the name (`acme-inc`, `acme-inc-2`, ...).
     */
    protected function uniqueSlugFrom(string $name): string
    {
        helper(['url', 'text']);
        $base = trim(substr(url_title(convert_accented_characters($name), '-', true), 0, 90), '-');
        if ($base === '' || preg_match(self::SLUG_PATTERN, $base) !== 1) {
            $base = 'org-' . bin2hex(random_bytes(4));
        }

        $slug = $base;

        for ($i = 2; $this->slugExists($slug); $i++) {
            $slug = $i <= 20 ? $base . '-' . $i : $base . '-' . bin2hex(random_bytes(3));
        }

        return $slug;
    }

    protected function slugExists(string $slug): bool
    {
        return $this->organizations()->withDeleted()->where('slug', $slug)->countAllResults() > 0;
    }

    /**
     * @param mixed $settings An array (JSON object) or null.
     *
     * @throws OrganizationException
     */
    protected function encodeSettings(mixed $settings): ?string
    {
        if ($settings === null || $settings === []) {
            return null;
        }
        if (! is_array($settings)) {
            throw OrganizationException::invalidInput();
        }
        $json = json_encode($settings, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($json === false || strlen($json) > 65535) {
            throw OrganizationException::invalidInput();
        }

        return $json;
    }

    /**
     * @param array<string, mixed> $metadata
     */
    protected function audit(string $event, ?int $userId, Organization $organization, array $metadata, ?int $actorId): void
    {
        service('auditLogger')->record($event, $userId, ['organization' => $organization->uuid] + $metadata, $actorId);
    }
}
