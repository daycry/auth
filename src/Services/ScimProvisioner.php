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

namespace Daycry\Auth\Services;

use CodeIgniter\Events\Events;
use CodeIgniter\Exceptions\LogicException;
use Config\Database;
use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Exceptions\OrganizationException;
use Daycry\Auth\Exceptions\ScimException;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Daycry\Auth\Interfaces\ScimProvisionerInterface;
use Daycry\Auth\Models\DeviceSessionModel;
use Daycry\Auth\Models\OrganizationMemberModel;
use Daycry\Auth\Models\RememberModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Throwable;

/**
 * SCIM 2.0 (RFC 7643/7644) Users and Groups for one organization.
 *
 * Mapping:
 *  - User `id` = the account uuid; `userName` = the e-mail address;
 *    `emails` = that single address; `externalId`, `name` and
 *    `displayName` live on the organization membership (per organization);
 *    `active` = membership status (active/suspended).
 *  - Groups = organization roles except `owner` (`id` = `displayName` = role).
 *
 * Isolation: only members of the organization are visible. Creating a user
 * whose e-mail already has an account links that account (unmanaged) without
 * changing it. Changes to the e--mail, deactivation side effects (session and
 * token termination) and the account itself are applied only to accounts the
 * organization manages (created through its SCIM). Owners are never demoted
 * through Groups.
 */
class ScimProvisioner implements ScimProvisionerInterface
{
    public const SCHEMA_USER          = 'urn:ietf:params:scim:schemas:core:2.0:User';
    public const SCHEMA_GROUP         = 'urn:ietf:params:scim:schemas:core:2.0:Group';
    public const SCHEMA_LIST          = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
    public const SCHEMA_PATCH         = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
    public const AUDIT_USER_CREATED   = 'scim.user_created';
    public const AUDIT_USER_LINKED    = 'scim.user_linked';
    public const AUDIT_USER_UPDATED   = 'scim.user_updated';
    public const AUDIT_USER_SUSPENDED = 'scim.user_suspended';
    public const AUDIT_USER_ACTIVATED = 'scim.user_reactivated';
    public const AUDIT_USER_REMOVED   = 'scim.user_removed';
    public const AUDIT_GROUP_UPDATED  = 'scim.group_updated';
    public const AUDIT_CHANGE_IGNORED = 'scim.unmanaged_change_ignored';
    protected const MAX_OPERATIONS    = 100;
    protected const MAX_GROUP_MEMBERS = 1000;
    protected const MAX_STRING        = 255;

    protected ?string $tokenId = null;

    public function forToken(ScimToken $token): static
    {
        $copy          = clone $this;
        $copy->tokenId = $token->uuid;

        return $copy;
    }

    protected function repository(): OrganizationRepositoryInterface
    {
        return service('organizationRepository');
    }

    protected function roles(): OrganizationRoles
    {
        return new OrganizationRoles();
    }

    protected function users(): UserModel
    {
        $provider = auth()->getProvider();
        if (! $provider instanceof UserModel) {
            throw new LogicException('SCIM provisioning requires Auth::$userProvider to be ' . UserModel::class . ' or a subclass.');
        }

        return $provider;
    }

    // ------------------------------------------------------------------
    // Users
    // ------------------------------------------------------------------

    public function listUsers(Organization $organization, ?string $filter, int $startIndex, int $count): array
    {
        [$startIndex, $count] = $this->paging($startIndex, $count);

        if ($filter !== null && trim($filter) !== '') {
            [$attribute, $value] = $this->parseFilter($filter, ['username', 'externalid', 'emails', 'emails.value', 'id']);
            $pairs               = $this->filterMembers($organization, $attribute, $value);
            $page                = array_slice($pairs, $startIndex - 1, $count);

            return $this->listResponse(array_map(fn (array $pair): array => $this->userResource($organization, $pair[0], $pair[1]), $page), count($pairs), $startIndex);
        }

        $total       = $this->repository()->countMembers($organization->id);
        $memberships = $count === 0 ? [] : $this->repository()->members($organization->id, $count, $startIndex - 1);
        $resources   = [];

        foreach ($this->usersFor($memberships) as [$user, $membership]) {
            $resources[] = $this->userResource($organization, $user, $membership);
        }

        return $this->listResponse($resources, $total, $startIndex);
    }

    public function getUser(Organization $organization, string $id): array
    {
        [$user, $membership] = $this->findMember($organization, $id);

        return $this->userResource($organization, $user, $membership);
    }

    public function createUser(Organization $organization, array $body): array
    {
        $this->assertSchema($body, self::SCHEMA_USER);
        $state = $this->stateFromBody($body, ['active' => true, 'externalId' => null, 'name' => null, 'displayName' => null, 'email' => null]);
        $email = $state['email'];
        if (! is_string($email)) {
            throw ScimException::invalidValue('userName or a primary e-mail address is required.');
        }
        $this->assertExternalIdFree($organization, $state['externalId'], null);

        $existing = $this->users()->findByCredentials(['email' => $email]);
        $options  = [
            'external_id' => $state['externalId'],
            'profile'     => $this->profileFrom($state),
            'status'      => $state['active'] ? OrganizationMembership::STATUS_ACTIVE : OrganizationMembership::STATUS_SUSPENDED,
        ];
        $role = $this->roles()->defaultRole();

        if ($existing instanceof User) {
            if ($this->repository()->membership($organization->id, (int) $existing->id) instanceof OrganizationMembership) {
                throw ScimException::uniqueness('A member with this userName already exists.');
            }
            // Link without taking over: no password reset, no profile change.
            $this->addMember($organization, $existing, $role, $options);
            $this->audit(self::AUDIT_USER_LINKED, $organization, (int) $existing->id);
            Events::trigger('scim-user-linked', $organization, $existing);
            $user = $existing;
        } else {
            $user = $this->createAccount($organization, $email, $role, $options);
            $this->audit(self::AUDIT_USER_CREATED, $organization, (int) $user->id);
            Events::trigger('scim-user-created', $organization, $user);
        }

        $membership = $this->repository()->membership($organization->id, (int) $user->id) ?? throw ScimException::notFound('User not found.');

        return $this->userResource($organization, $this->reload($user), $membership);
    }

    public function replaceUser(Organization $organization, string $id, array $body): array
    {
        $this->assertSchema($body, self::SCHEMA_USER);
        [$user, $membership] = $this->findMember($organization, $id);
        $current             = $this->stateOf($user, $membership);

        // PUT replaces the organization-scoped attributes; omitted ones are
        // cleared. `active` and the e-mail are kept when omitted.
        $state = $this->stateFromBody($body, [
            'active'      => $current['active'],
            'externalId'  => null,
            'name'        => null,
            'displayName' => null,
            'email'       => $current['email'],
        ]);

        return $this->apply($organization, $user, $membership, $current, $state);
    }

    public function patchUser(Organization $organization, string $id, array $body): array
    {
        $operations          = $this->operations($body);
        [$user, $membership] = $this->findMember($organization, $id);
        $current             = $this->stateOf($user, $membership);
        $state               = $current;

        foreach ($operations as $operation) {
            [$op, $path, $value] = $operation;
            if ($path === null) {
                if ($op === 'remove') {
                    throw new ScimException('A remove operation requires a path.', 400, 'noTarget');
                }
                if (! is_array($value) || array_is_list($value)) {
                    throw ScimException::invalidSyntax('An operation without a path needs an object value.');
                }

                foreach ($value as $key => $item) {
                    $state = $this->applyPath($state, (string) $key, $op, $item);
                }

                continue;
            }

            $state = $this->applyPath($state, $path, $op, $value);
        }

        return $this->apply($organization, $user, $membership, $current, $state);
    }

    public function deleteUser(Organization $organization, string $id): void
    {
        [$user, $membership] = $this->findMember($organization, $id);

        try {
            $this->repository()->removeMember($organization->id, (int) $user->id);
        } catch (OrganizationException $e) {
            throw $this->fromDomain($e);
        }

        if ($this->canManageGlobalAccount($membership)) {
            $this->terminateSessions($user);
        }

        $this->audit(self::AUDIT_USER_REMOVED, $organization, (int) $user->id, ['managed' => $membership->isManaged()]);
        Events::trigger('scim-user-deleted', $organization, (int) $user->id, $membership->isManaged());
    }

    // ------------------------------------------------------------------
    // Groups (organization roles)
    // ------------------------------------------------------------------

    public function listGroups(Organization $organization, ?string $filter, int $startIndex, int $count, bool $withMembers = true): array
    {
        [$startIndex, $count] = $this->paging($startIndex, $count);
        $roles                = $this->groupRoles();

        if ($filter !== null && trim($filter) !== '') {
            [, $value] = $this->parseFilter($filter, ['displayname', 'id']);
            $roles     = in_array(strtolower($value), $roles, true) ? [strtolower($value)] : [];
        }

        $page = array_slice($roles, $startIndex - 1, $count);

        return $this->listResponse(array_map(fn (string $role): array => $this->groupResource($organization, $role, $withMembers), $page), count($roles), $startIndex);
    }

    public function getGroup(Organization $organization, string $id, bool $withMembers = true): array
    {
        return $this->groupResource($organization, $this->findGroup($id), $withMembers);
    }

    public function patchGroup(Organization $organization, string $id, array $body): array
    {
        $role       = $this->findGroup($id);
        $operations = $this->operations($body);
        $default    = $this->roles()->defaultRole();
        $changed    = [];

        $db = Database::connect(setting('Auth.DBGroup'));
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            foreach ($operations as [$op, $path, $value]) {
                $normalized = $path === null ? null : strtolower($path);

                if ($normalized === null) {
                    if ($op === 'remove' || ! is_array($value) || array_is_list($value)) {
                        throw ScimException::invalidSyntax();
                    }

                    foreach ($value as $key => $item) {
                        $key = strtolower((string) $key);
                        if ($key === 'members') {
                            $changed = [...$changed, ...$this->setGroupMembers($organization, $role, $this->memberIds($item), $op === 'replace', $default)];
                        } elseif (in_array($key, ['displayname', 'id'], true)) {
                            if (! is_string($item) || strtolower($item) !== $role) {
                                throw ScimException::mutability('Group names are the organization roles and cannot be changed.');
                            }
                        } else {
                            throw ScimException::invalidPath();
                        }
                    }

                    continue;
                }

                if ($normalized === 'members') {
                    if ($op === 'remove') {
                        $ids     = $value === null ? null : $this->memberIds($value);
                        $changed = [...$changed, ...$this->removeGroupMembers($organization, $role, $ids, $default)];
                    } else {
                        $changed = [...$changed, ...$this->setGroupMembers($organization, $role, $this->memberIds($value), $op === 'replace', $default)];
                    }

                    continue;
                }

                if (preg_match('/^members\[\s*value\s+eq\s+"([^"]{1,64})"\s*\]$/i', $path, $match) === 1 && $op === 'remove') {
                    $changed = [...$changed, ...$this->removeGroupMembers($organization, $role, [$match[1]], $default)];

                    continue;
                }

                if ($normalized === 'displayname') {
                    throw ScimException::mutability('Group names are the organization roles and cannot be changed.');
                }

                throw ScimException::invalidPath();
            }

            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        if ($changed !== []) {
            $this->audit(self::AUDIT_GROUP_UPDATED, $organization, null, ['group' => $role, 'members' => count($changed)]);
            Events::trigger('scim-group-updated', $organization, $role);
        }

        return $this->groupResource($organization, $role, true);
    }

    // ------------------------------------------------------------------
    // Internals: state and persistence
    // ------------------------------------------------------------------

    /**
     * The SCIM-visible state of a member.
     *
     * @return array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null}
     */
    protected function stateOf(User $user, OrganizationMembership $membership): array
    {
        $profile = $membership->profile ?? [];

        return [
            'active'      => $membership->isActive(),
            'externalId'  => $membership->external_id,
            'name'        => isset($profile['name']) && is_array($profile['name']) ? $profile['name'] : null,
            'displayName' => isset($profile['displayName']) && is_string($profile['displayName']) ? $profile['displayName'] : null,
            'email'       => $user->getEmail(),
        ];
    }

    /**
     * Builds a state from a full User representation (POST / PUT).
     *
     * @param array<string, mixed>                                                                                                         $body
     * @param array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null} $defaults
     *
     * @return array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null}
     */
    protected function stateFromBody(array $body, array $defaults): array
    {
        $state = $defaults;
        $body  = array_change_key_case($body, CASE_LOWER);

        foreach (['active', 'externalid', 'name', 'displayname'] as $key) {
            if (array_key_exists($key, $body)) {
                $state = $this->applyPath($state, $key, 'replace', $body[$key]);
            }
        }

        // The e-mail: a primary `emails` entry wins over `userName`.
        if (array_key_exists('emails', $body) && $body['emails'] !== null && $body['emails'] !== []) {
            $state = $this->applyPath($state, 'emails', 'replace', $body['emails']);
        } elseif (array_key_exists('username', $body)) {
            $state = $this->applyPath($state, 'userName', 'replace', $body['username']);
        }

        return $state;
    }

    /**
     * Applies one attribute operation to a state.
     *
     * @param array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null} $state
     *
     * @return array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null}
     */
    protected function applyPath(array $state, string $path, string $op, mixed $value): array
    {
        $path = trim($path);
        if (str_starts_with(strtolower($path), strtolower(self::SCHEMA_USER . ':'))) {
            $path = substr($path, strlen(self::SCHEMA_USER) + 1);
        }
        $key    = strtolower($path);
        $remove = $op === 'remove';

        switch ($key) {
            case 'active':
                if ($remove) {
                    throw ScimException::mutability('active cannot be removed.');
                }
                $state['active'] = $this->toBool($value);

                return $state;

            case 'externalid':
                $state['externalId'] = $remove ? null : $this->optionalString($value);

                return $state;

            case 'displayname':
                $state['displayName'] = $remove ? null : $this->optionalString($value);

                return $state;

            case 'name':
                if ($remove || $value === null) {
                    $state['name'] = null;

                    return $state;
                }
                if (! is_array($value) || array_is_list($value)) {
                    throw ScimException::invalidValue('name must be an object.');
                }
                $name = $op === 'add' ? ($state['name'] ?? []) : [];

                foreach ($value as $sub => $item) {
                    $name = $this->setNamePart($name, (string) $sub, $item);
                }
                $state['name'] = $name === [] ? null : $name;

                return $state;

            case 'name.givenname':
            case 'name.familyname':
            case 'name.formatted':
            case 'name.middlename':
                $name          = $state['name'] ?? [];
                $name          = $this->setNamePart($name, substr($path, 5), $remove ? null : $value);
                $state['name'] = $name === [] ? null : $name;

                return $state;

            case 'username':
                if ($remove) {
                    throw ScimException::mutability('userName cannot be removed.');
                }
                $state['email'] = $this->email($value);

                return $state;

            case 'emails':
                if ($remove) {
                    throw ScimException::mutability('The e-mail address cannot be removed.');
                }
                $state['email'] = $this->primaryEmail($value);

                return $state;
        }

        // emails[type eq "work"].value / emails[primary eq true].value
        if (preg_match('/^emails\[\s*(type\s+eq\s+"[a-z]{1,16}"|primary\s+eq\s+true)\s*\]\.value$/i', $path) === 1) {
            if ($remove) {
                throw ScimException::mutability('The e-mail address cannot be removed.');
            }
            $state['email'] = $this->email($value);

            return $state;
        }

        throw ScimException::invalidPath('Unsupported attribute path: ' . substr($path, 0, 100));
    }

    /**
     * Persists the difference between two states.
     *
     * @param array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null} $before
     * @param array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null} $after
     *
     * @return array<string, mixed>
     */
    protected function apply(Organization $organization, User $user, OrganizationMembership $membership, array $before, array $after): array
    {
        $userId  = (int) $user->id;
        $managed = $this->canManageGlobalAccount($membership);
        $changed = [];

        $ignoredEmailChange = false;
        $db                 = Database::connect(setting('Auth.DBGroup'));
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            if ($after['externalId'] !== $before['externalId']) {
                $this->assertExternalIdFree($organization, $after['externalId'], $userId);
            }

            if ($after['externalId'] !== $before['externalId'] || $after['name'] !== $before['name'] || $after['displayName'] !== $before['displayName']) {
                $this->repository()->updateMembership($organization->id, $userId, [
                    'external_id' => $after['externalId'],
                    'profile'     => $this->profileFrom($after),
                ]);
                $changed[] = 'profile';
            }

            if ($after['email'] !== null && $after['email'] !== $before['email']) {
                if ($managed) {
                    $this->changeEmail($user, $after['email']);
                    $changed[] = 'email';
                } else {
                    $ignoredEmailChange = true;
                }
            }

            if ($after['active'] !== $before['active']) {
                $status = $after['active'] ? OrganizationMembership::STATUS_ACTIVE : OrganizationMembership::STATUS_SUSPENDED;

                try {
                    $this->repository()->setStatus($organization->id, $userId, $status);
                } catch (OrganizationException $e) {
                    throw $this->fromDomain($e);
                }

                if (! $after['active'] && $managed) {
                    $this->terminateSessions($user);
                }
            }

            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        if ($ignoredEmailChange) {
            $this->audit(self::AUDIT_CHANGE_IGNORED, $organization, $userId, ['attribute' => 'email']);
        }
        if ($after['active'] !== $before['active']) {
            $this->audit($after['active'] ? self::AUDIT_USER_ACTIVATED : self::AUDIT_USER_SUSPENDED, $organization, $userId, ['managed' => $managed]);
            Events::trigger($after['active'] ? 'scim-user-reactivated' : 'scim-user-deactivated', $organization, $user, $managed);
        }

        if ($changed !== []) {
            $this->audit(self::AUDIT_USER_UPDATED, $organization, $userId, ['fields' => $changed]);
            Events::trigger('scim-user-updated', $organization, $user);
        }

        $fresh = $this->repository()->membership($organization->id, $userId) ?? throw ScimException::notFound('User not found.');

        return $this->userResource($organization, $this->reload($user), $fresh);
    }

    /**
     * Creates a password-less account managed by the organization.
     *
     * @param array{external_id: string|null, profile: array<string, mixed>|null, status: string} $options
     */
    protected function createAccount(Organization $organization, string $email, string $role, array $options): User
    {
        $users = $this->users();
        $db    = Database::connect(setting('Auth.DBGroup'));
        if (! $db->transException(true)->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            $user = $users->createUserEntity([
                'username' => $this->usernameFrom($email),
                'active'   => true,
            ]);
            $user->setEmail($email);
            $users->save($user);
            $user = $users->findById($users->getInsertID()) ?? throw new LogicException('The provisioned account could not be read back.');
            $users->addToDefaultGroup($user);
            $this->repository()->addMember($organization->id, (int) $user->id, $role, $options + ['managed' => true, 'managed_source' => OrganizationMembership::SOURCE_SCIM]);
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        return $user;
    }

    /**
     * @param array{external_id: string|null, profile: array<string, mixed>|null, status: string} $options
     */
    protected function addMember(Organization $organization, User $user, string $role, array $options): void
    {
        try {
            $this->repository()->addMember($organization->id, (int) $user->id, $role, $options + ['managed' => false]);
        } catch (OrganizationException $e) {
            throw $this->fromDomain($e);
        }
    }

    /**
     * Changes the login e-mail of a managed account.
     */
    protected function changeEmail(User $user, string $email): void
    {
        $existing = $this->users()->findByCredentials(['email' => $email]);
        if ($existing instanceof User && (int) $existing->id !== (int) $user->id) {
            throw ScimException::uniqueness('Another account already uses this e-mail address.');
        }

        /** @var UserIdentityModel $identities */
        $identities = model(UserIdentityModel::class);
        $identity   = $identities->getIdentityByType($user, IdentityType::EMAIL_PASSWORD->value);
        if ($identity === null) {
            $identities->createEmailIdentity($user, ['email' => $email, 'password' => '']);

            return;
        }

        $identities->builder()->where('id', $identity->id)->update(['secret' => strtolower($email)]);
    }

    /**
     * Never alter the global sign-in of an account shared across organizations.
     */
    protected function canManageGlobalAccount(OrganizationMembership $membership): bool
    {
        if (! $membership->isManaged()) {
            return false;
        }

        foreach ($this->repository()->membershipsForUser($membership->user_id) as $other) {
            if ($other->organization_id !== $membership->organization_id) {
                return false;
            }
        }

        return true;
    }

    /**
     * Ends every way the account is signed in: device sessions, remember-me
     * cookies, JWTs (token version) and access tokens.
     */
    protected function terminateSessions(User $user): void
    {
        $user->revokeIssuedTokens();
        model(RememberModel::class)->purgeRememberTokensByUserId($user->id);
        model(DeviceSessionModel::class)->terminateAllForUser($user);
        service('accessTokenRepository')->softRevokeAllAccessTokens($user);
    }

    // ------------------------------------------------------------------
    // Internals: lookups
    // ------------------------------------------------------------------

    /**
     * A member of the organization by account uuid (any status).
     *
     * @return array{0: User, 1: OrganizationMembership}
     */
    protected function findMember(Organization $organization, string $id): array
    {
        $user = preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $id) === 1
            ? $this->users()->where('uuid', strtolower($id))->first()
            : null;
        $membership = $user instanceof User ? $this->repository()->membership($organization->id, (int) $user->id) : null;

        // Same answer for "no such account" and "not a member of this organization".
        if (! $user instanceof User || ! $membership instanceof OrganizationMembership) {
            throw ScimException::notFound('User not found.');
        }

        return [$user, $membership];
    }

    /**
     * @return list<array{0: User, 1: OrganizationMembership}>
     */
    protected function filterMembers(Organization $organization, string $attribute, string $value): array
    {
        $pairs = [];

        if ($attribute === 'externalid') {
            /** @var OrganizationMemberModel $model */
            $model       = model(OrganizationMemberModel::class);
            $memberships = $model->where('organization_id', $organization->id)->where('external_id', $value)->findAll(10);

            return $this->usersFor($memberships);
        }

        if ($attribute === 'id') {
            try {
                $pairs[] = $this->findMember($organization, $value);
            } catch (ScimException) {
                return [];
            }

            return $pairs;
        }

        // userName / emails: the e-mail address.
        if (filter_var($value, FILTER_VALIDATE_EMAIL) === false) {
            return [];
        }
        $user = $this->users()->findByCredentials(['email' => $value]);
        if (! $user instanceof User) {
            return [];
        }
        $membership = $this->repository()->membership($organization->id, (int) $user->id);

        return $membership instanceof OrganizationMembership ? [[$this->reload($user), $membership]] : [];
    }

    /**
     * @param list<OrganizationMembership> $memberships
     *
     * @return list<array{0: User, 1: OrganizationMembership}>
     */
    protected function usersFor(array $memberships): array
    {
        if ($memberships === []) {
            return [];
        }

        $ids    = array_map(static fn (OrganizationMembership $m): int => $m->user_id, $memberships);
        $emails = $this->emailsFor($ids);
        $byId   = [];

        foreach ($this->users()->whereIn('id', $ids)->findAll() as $user) {
            if (isset($emails[(int) $user->id])) {
                $user->setEmail($emails[(int) $user->id]);
            }
            $byId[(int) $user->id] = $user;
        }

        $pairs = [];

        foreach ($memberships as $membership) {
            if (isset($byId[$membership->user_id])) {
                $pairs[] = [$byId[$membership->user_id], $membership];
            }
        }

        return $pairs;
    }

    protected function reload(User $user): User
    {
        $fresh = $this->users()->findById($user->id);

        return $fresh instanceof User ? $fresh : $user;
    }

    /**
     * Login e-mail addresses of several accounts in one query.
     *
     * @param list<int> $userIds
     *
     * @return array<int, string>
     */
    protected function emailsFor(array $userIds): array
    {
        if ($userIds === []) {
            return [];
        }

        /** @var UserIdentityModel $identities */
        $identities = model(UserIdentityModel::class);
        $rows       = $identities->builder()
            ->select('user_id, secret')
            ->whereIn('user_id', $userIds)
            ->where('type', IdentityType::EMAIL_PASSWORD->value)
            ->get()
            ->getResultArray();

        $emails = [];

        foreach ($rows as $row) {
            $emails[(int) $row['user_id']] = (string) $row['secret'];
        }

        return $emails;
    }

    /**
     * Organization roles exposed as SCIM groups (all but `owner`).
     *
     * @return list<string>
     */
    protected function groupRoles(): array
    {
        return array_values(array_filter(array_keys($this->roles()->all()), static fn (string $role): bool => $role !== OrganizationRoles::OWNER));
    }

    protected function findGroup(string $id): string
    {
        $role = strtolower(trim($id));
        if (! in_array($role, $this->groupRoles(), true)) {
            throw ScimException::notFound('Group not found.');
        }

        return $role;
    }

    /**
     * Sets the role of the listed members; with $replace, members of the role
     * not listed fall back to the default role. Owners are left untouched.
     *
     * @param list<string> $ids
     *
     * @return list<int> Changed user ids.
     */
    protected function setGroupMembers(Organization $organization, string $role, array $ids, bool $replace, string $default): array
    {
        $targets = [];

        foreach ($ids as $id) {
            [$user, $membership]      = $this->findMemberOrInvalid($organization, $id);
            $targets[(int) $user->id] = $membership;
        }

        $changed = [];
        if ($replace && $role !== $default) {
            foreach ($this->membersWithRole($organization, $role) as $membership) {
                if (! isset($targets[$membership->user_id])) {
                    $this->repository()->setRole($organization->id, $membership->user_id, $default);
                    $changed[] = $membership->user_id;
                }
            }
        }

        foreach ($targets as $userId => $membership) {
            if ($membership->role === OrganizationRoles::OWNER || $membership->role === $role) {
                continue;
            }
            $this->repository()->setRole($organization->id, $userId, $role);
            $changed[] = $userId;
        }

        return $changed;
    }

    /**
     * Moves members out of a role (to the default role).
     *
     * @param list<string>|null $ids Null = every member of the role.
     *
     * @return list<int>
     */
    protected function removeGroupMembers(Organization $organization, string $role, ?array $ids, string $default): array
    {
        if ($role === $default) {
            // Everyone has a role: leaving the default one is a no-op.
            return [];
        }

        $memberships = [];
        if ($ids === null) {
            $memberships = $this->membersWithRole($organization, $role);
        } else {
            foreach ($ids as $id) {
                $memberships[] = $this->findMemberOrInvalid($organization, $id)[1];
            }
        }

        $changed = [];

        foreach ($memberships as $membership) {
            if ($membership->role === $role) {
                $this->repository()->setRole($organization->id, $membership->user_id, $default);
                $changed[] = $membership->user_id;
            }
        }

        return $changed;
    }

    /**
     * @return array{0: User, 1: OrganizationMembership}
     */
    protected function findMemberOrInvalid(Organization $organization, string $id): array
    {
        try {
            return $this->findMember($organization, $id);
        } catch (ScimException) {
            throw ScimException::invalidValue('Unknown group member.');
        }
    }

    /**
     * @return list<OrganizationMembership>
     */
    protected function membersWithRole(Organization $organization, string $role): array
    {
        /** @var OrganizationMemberModel $model */
        $model = model(OrganizationMemberModel::class);

        /** @var list<OrganizationMembership> */
        return $model->where('organization_id', $organization->id)->where('role', $role)->orderBy('id', 'ASC')->findAll(self::MAX_GROUP_MEMBERS);
    }

    // ------------------------------------------------------------------
    // Internals: representation
    // ------------------------------------------------------------------

    /**
     * @return array<string, mixed>
     */
    protected function userResource(Organization $organization, User $user, OrganizationMembership $membership): array
    {
        $state    = $this->stateOf($user, $membership);
        $resource = [
            'schemas'  => [self::SCHEMA_USER],
            'id'       => (string) $user->uuid,
            'userName' => $state['email'] ?? (string) $user->username,
            'active'   => $state['active'],
        ];
        if ($state['externalId'] !== null) {
            $resource['externalId'] = $state['externalId'];
        }
        if ($state['name'] !== null) {
            $resource['name'] = $state['name'];
        }
        if ($state['displayName'] !== null) {
            $resource['displayName'] = $state['displayName'];
        }
        if ($state['email'] !== null) {
            $resource['emails'] = [['value' => $state['email'], 'type' => 'work', 'primary' => true]];
        }
        if ($membership->role !== OrganizationRoles::OWNER) {
            $resource['groups'] = [['value' => $membership->role, 'display' => $membership->role, '$ref' => $this->location('Groups', $membership->role)]];
        }
        $resource['meta'] = [
            'resourceType' => 'User',
            'created'      => $this->timestamp($membership->created_at ?? null),
            'lastModified' => $this->timestamp($membership->updated_at ?? $membership->created_at ?? null),
            'location'     => $this->location('Users', (string) $user->uuid),
        ];

        return $resource;
    }

    /**
     * @return array<string, mixed>
     */
    protected function groupResource(Organization $organization, string $role, bool $withMembers): array
    {
        $resource = [
            'schemas'     => [self::SCHEMA_GROUP],
            'id'          => $role,
            'displayName' => $role,
        ];

        if ($withMembers) {
            $members = [];

            foreach ($this->usersFor($this->membersWithRole($organization, $role)) as [$user]) {
                $members[] = ['value' => (string) $user->uuid, 'display' => $user->getEmail() ?? (string) $user->username, '$ref' => $this->location('Users', (string) $user->uuid)];
            }
            $resource['members'] = $members;
        }

        $resource['meta'] = ['resourceType' => 'Group', 'location' => $this->location('Groups', $role)];

        return $resource;
    }

    /**
     * @param list<array<string, mixed>> $resources
     *
     * @return array<string, mixed>
     */
    protected function listResponse(array $resources, int $total, int $startIndex): array
    {
        return [
            'schemas'      => [self::SCHEMA_LIST],
            'totalResults' => $total,
            'startIndex'   => $startIndex,
            'itemsPerPage' => count($resources),
            'Resources'    => $resources,
        ];
    }

    protected function location(string $type, string $id): string
    {
        return rtrim(site_url('scim/v2/' . $type), '/') . '/' . rawurlencode($id);
    }

    protected function timestamp(mixed $value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }

        $time = strtotime((string) $value);

        return $time === false ? null : gmdate('Y-m-d\TH:i:s\Z', $time);
    }

    // ------------------------------------------------------------------
    // Internals: parsing and validation
    // ------------------------------------------------------------------

    /**
     * @return array{0: int, 1: int}
     */
    protected function paging(int $startIndex, int $count): array
    {
        $max = max(1, (int) (setting('AuthOrganizations.scimMaxResults') ?? 100));

        return [max(1, $startIndex), max(0, min($max, $count))];
    }

    /**
     * Parses `<attribute> eq "<value>"`.
     *
     * @param list<string> $allowed Lowercased attribute names.
     *
     * @return array{0: string, 1: string}
     */
    protected function parseFilter(string $filter, array $allowed): array
    {
        if (strlen($filter) > 512 || preg_match('/^\s*([a-zA-Z.:0-9]+)\s+eq\s+"((?:[^"\\\\]|\\\\.)*)"\s*$/i', $filter, $match) !== 1) {
            throw ScimException::invalidFilter();
        }

        $attribute = strtolower($match[1]);
        if (str_starts_with($attribute, strtolower(self::SCHEMA_USER) . ':')) {
            $attribute = substr($attribute, strlen(self::SCHEMA_USER) + 1);
        }
        if (! in_array($attribute, $allowed, true)) {
            throw ScimException::invalidFilter();
        }

        $value = json_decode('"' . $match[2] . '"');
        if (! is_string($value)) {
            throw ScimException::invalidFilter();
        }

        return [$attribute, $value];
    }

    /**
     * Normalised PatchOp operations: list of [op, path|null, value].
     *
     * @param array<string, mixed> $body
     *
     * @return list<array{0: string, 1: string|null, 2: mixed}>
     */
    protected function operations(array $body): array
    {
        $schemas = $body['schemas'] ?? [self::SCHEMA_PATCH];
        if (! is_array($schemas) || ! in_array(self::SCHEMA_PATCH, $schemas, true)) {
            throw ScimException::invalidSyntax('The PatchOp schema is required.');
        }

        $operations = $body['Operations'] ?? $body['operations'] ?? null;
        if (! is_array($operations) || $operations === [] || ! array_is_list($operations) || count($operations) > self::MAX_OPERATIONS) {
            throw ScimException::invalidSyntax('Operations must be a non-empty list.');
        }

        $out = [];

        foreach ($operations as $operation) {
            if (! is_array($operation)) {
                throw ScimException::invalidSyntax();
            }
            $operation = array_change_key_case($operation, CASE_LOWER);
            $op        = is_string($operation['op'] ?? null) ? strtolower($operation['op']) : '';
            if (! in_array($op, ['add', 'replace', 'remove'], true)) {
                throw ScimException::invalidSyntax('Unsupported operation.');
            }
            $path = $operation['path'] ?? null;
            if ($path !== null && (! is_string($path) || $path === '' || strlen($path) > 256)) {
                throw ScimException::invalidPath();
            }
            if ($op !== 'remove' && ! array_key_exists('value', $operation)) {
                throw ScimException::invalidSyntax('The operation needs a value.');
            }
            $out[] = [$op, $path, $operation['value'] ?? null];
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $body
     */
    protected function assertSchema(array $body, string $schema): void
    {
        if (array_key_exists('schemas', $body) && (! is_array($body['schemas']) || ! in_array($schema, $body['schemas'], true))) {
            throw ScimException::invalidSyntax('The ' . $schema . ' schema is required.');
        }
    }

    protected function assertExternalIdFree(Organization $organization, ?string $externalId, ?int $userId): void
    {
        if ($externalId === null) {
            return;
        }

        /** @var OrganizationMemberModel $model */
        $model = model(OrganizationMemberModel::class);
        $query = $model->where('organization_id', $organization->id)->where('external_id', $externalId);
        if ($userId !== null) {
            $query->where('user_id !=', $userId);
        }

        if ($query->countAllResults() > 0) {
            throw ScimException::uniqueness('externalId is already used in this organization.');
        }
    }

    protected function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_string($value) && in_array(strtolower($value), ['true', 'false'], true)) {
            return strtolower($value) === 'true';
        }

        throw ScimException::invalidValue('active must be a boolean.');
    }

    protected function optionalString(mixed $value): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (! is_string($value) || mb_strlen($value) > self::MAX_STRING || preg_match('/[\x00-\x1F\x7F]/u', $value) !== 0) {
            throw ScimException::invalidValue();
        }

        return $value;
    }

    /**
     * @param array<string, string> $name
     *
     * @return array<string, string>
     */
    protected function setNamePart(array $name, string $part, mixed $value): array
    {
        $parts = ['givenname' => 'givenName', 'familyname' => 'familyName', 'formatted' => 'formatted', 'middlename' => 'middleName', 'honorificprefix' => 'honorificPrefix', 'honorificsuffix' => 'honorificSuffix'];
        $key   = $parts[strtolower($part)] ?? throw ScimException::invalidPath('Unsupported name attribute.');
        $value = $this->optionalString($value);

        if ($value === null) {
            unset($name[$key]);
        } else {
            $name[$key] = $value;
        }

        return $name;
    }

    protected function email(mixed $value): string
    {
        if (! is_string($value)) {
            throw ScimException::invalidValue('An e-mail address is required.');
        }
        $email = strtolower(trim($value));
        if ($email === '' || strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw ScimException::invalidValue('userName must be an e-mail address.');
        }

        return $email;
    }

    protected function primaryEmail(mixed $value): string
    {
        if (! is_array($value) || ! array_is_list($value) || $value === [] || count($value) > 10) {
            throw ScimException::invalidValue('emails must be a list.');
        }

        $chosen = null;

        foreach ($value as $entry) {
            if (! is_array($entry) || ! array_key_exists('value', $entry)) {
                throw ScimException::invalidValue('emails entries need a value.');
            }
            if ($chosen === null || ($entry['primary'] ?? false) === true || ($entry['primary'] ?? null) === 'true') {
                $chosen = $entry['value'];
            }
        }

        return $this->email($chosen);
    }

    /**
     * @param array{active: bool, externalId: string|null, name: array<string, string>|null, displayName: string|null, email: string|null} $state
     *
     * @return array<string, mixed>|null
     */
    protected function profileFrom(array $state): ?array
    {
        $profile = array_filter(['name' => $state['name'], 'displayName' => $state['displayName']], static fn ($value): bool => $value !== null && $value !== []);

        return $profile === [] ? null : $profile;
    }

    /**
     * @return list<string>
     */
    protected function memberIds(mixed $value): array
    {
        if (! is_array($value) || ! array_is_list($value) || count($value) > self::MAX_GROUP_MEMBERS) {
            throw ScimException::invalidValue('members must be a list.');
        }

        $ids = [];

        foreach ($value as $member) {
            if (! is_array($member) || ! is_string($member['value'] ?? null)) {
                throw ScimException::invalidValue('members entries need a value.');
            }
            $ids[] = $member['value'];
        }

        return $ids;
    }

    protected function usernameFrom(string $email): string
    {
        $local = preg_replace('/[^a-z0-9._-]/', '', strtolower(explode('@', $email)[0])) ?? '';
        $local = substr($local === '' ? 'user' : $local, 0, 30);

        return $local . '_' . bin2hex(random_bytes(3));
    }

    protected function fromDomain(OrganizationException $e): ScimException
    {
        return match ($e->getCode()) {
            OrganizationException::LAST_OWNER     => ScimException::mutability($e->getMessage()),
            OrganizationException::ALREADY_MEMBER => ScimException::uniqueness($e->getMessage()),
            OrganizationException::NOT_MEMBER     => ScimException::notFound('User not found.'),
            default                               => ScimException::invalidValue($e->getMessage()),
        };
    }

    /**
     * @param array<string, mixed> $metadata
     */
    protected function audit(string $event, Organization $organization, ?int $userId, array $metadata = []): void
    {
        service('auditLogger')->record($event, $userId, ['organization' => $organization->uuid, 'token' => $this->tokenId] + $metadata);
    }
}
