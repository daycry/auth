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

namespace Daycry\Auth\Controllers;

use CodeIgniter\Events\Events;
use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Exceptions\OrganizationException;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;

/**
 * JSON endpoints for organizations, members and invitations.
 *
 * Every action 404s while `AuthOrganizations::$enabled` is false. Requests for
 * an organization the signed-in user is not an active member of answer 404
 * (the same as an unknown organization); members whose role lacks the
 * permission get 403.
 */
class OrganizationController extends BaseAuthController
{
    protected function getValidationRules(): array
    {
        return [];
    }

    /**
     * Whether organizations are enabled.
     */
    protected function enabled(): bool
    {
        return (bool) (setting('AuthOrganizations.enabled') ?? false);
    }

    protected function repository(): OrganizationRepositoryInterface
    {
        return service('organizationRepository');
    }

    protected function roles(): OrganizationRoles
    {
        return new OrganizationRoles();
    }

    /**
     * Organization administration and membership changes require the real user.
     */
    protected function refusedWhileImpersonating(string $method): bool
    {
        return in_array($method, ['create', 'update', 'delete', 'changeRole', 'removeMember', 'invite', 'revokeInvitation', 'acceptInvitation'], true);
    }

    /**
     * GET organizations: the signed-in user's organizations and roles.
     */
    public function index(): ResponseInterface
    {
        if (($denied = $this->guard()) !== null) {
            return $denied;
        }
        $user = $this->currentUser();
        $list = [];

        foreach ($this->repository()->forUser((int) $user->id) as $organization) {
            $list[] = $organization->toPublicArray() + ['role' => $user->organizationRole($organization)];
        }

        $current = service('organizationContext')->current();

        return $this->json(['status' => 'ok', 'organizations' => $list, 'current' => $current?->uuid]);
    }

    /**
     * POST organizations {name, slug?}: creates an organization owned by the
     * signed-in user (when `allowUserCreateOrganizations` is on).
     */
    public function create(): ResponseInterface
    {
        if (($denied = $this->guard()) !== null) {
            return $denied;
        }
        $user = $this->currentUser();

        if (! (bool) (setting('AuthOrganizations.allowUserCreateOrganizations') ?? false)) {
            return $this->error(lang('AuthOrganizations.creationDisabled'), 403, 'forbidden');
        }
        $max = (int) (setting('AuthOrganizations.maxOrganizationsPerUser') ?? 0);
        if ($max > 0 && $this->repository()->countOwnedBy((int) $user->id) >= $max) {
            return $this->error(lang('AuthOrganizations.limitReached'), 403, 'limit_reached');
        }

        $input = $this->input();

        try {
            $organization = $this->repository()->create([
                'name' => $input['name'] ?? null,
                'slug' => isset($input['slug']) && is_string($input['slug']) ? $input['slug'] : null,
            ], $user, (int) $user->id);
        } catch (OrganizationException $e) {
            return $this->domainError($e);
        }

        return $this->json(['status' => 'ok', 'organization' => $organization->toPublicArray() + ['role' => OrganizationRoles::OWNER]], 201);
    }

    /**
     * GET organizations/{id}
     */
    public function show(string $identifier): ResponseInterface
    {
        [$organization, $membership, $denied] = $this->member($identifier, 'organization.view');
        if ($denied !== null) {
            return $denied;
        }

        return $this->json(['status' => 'ok', 'organization' => $organization->toPublicArray() + [
            'role'    => $membership->role,
            'members' => $this->repository()->countMembers($organization->id),
        ]]);
    }

    /**
     * POST organizations/{id} {name?, slug?, settings?}
     */
    public function update(string $identifier): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier, 'organization.update');
        if ($denied !== null) {
            return $denied;
        }

        $data = array_intersect_key($this->input(), array_flip(['name', 'slug', 'settings']));

        try {
            $organization = $this->repository()->update($organization, $data, (int) $this->currentUser()->id);
        } catch (OrganizationException $e) {
            return $this->domainError($e);
        }

        return $this->json(['status' => 'ok', 'organization' => $organization->toPublicArray()]);
    }

    /**
     * POST organizations/{id}/delete
     */
    public function delete(string $identifier): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier, 'organization.delete');
        if ($denied !== null) {
            return $denied;
        }

        $this->repository()->delete($organization, (int) $this->currentUser()->id);
        if (service('organizationContext')->current()?->id === $organization->id) {
            service('organizationContext')->clear();
        }

        return $this->json(['status' => 'ok']);
    }

    /**
     * POST organizations/{id}/switch: makes it the current organization.
     */
    public function switch(string $identifier): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier);
        if ($denied !== null) {
            return $denied;
        }

        service('organizationContext')->set($organization);

        return $this->json(['status' => 'ok', 'current' => $organization->uuid]);
    }

    /**
     * GET organizations/{id}/members?page=&per_page=
     */
    public function members(string $identifier): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier, 'members.view');
        if ($denied !== null) {
            return $denied;
        }

        $perPage = max(1, min(100, (int) ($this->request->getGet('per_page') ?? 50)));
        $page    = max(1, min(100000, (int) ($this->request->getGet('page') ?? 1)));
        $rows    = $this->repository()->members($organization->id, $perPage, ($page - 1) * $perPage);

        return $this->json([
            'status'   => 'ok',
            'members'  => $this->presentMembers($rows),
            'page'     => $page,
            'per_page' => $perPage,
            'total'    => $this->repository()->countMembers($organization->id),
        ]);
    }

    /**
     * POST organizations/{id}/members/{userUuid}/role {role}
     */
    public function changeRole(string $identifier, string $userUuid): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier, 'members.manage');
        if ($denied !== null) {
            return $denied;
        }

        $target = $this->findUserByUuid($userUuid);
        $role   = $this->input()['role'] ?? null;
        if (! $target instanceof User) {
            return $this->error(lang('AuthOrganizations.memberNotFound'), 404, 'not_found');
        }
        if (! is_string($role) || $role === '') {
            return $this->error(lang('AuthOrganizations.invalidInput'), 422, 'invalid_input');
        }

        try {
            $membership = $this->repository()->setRole($organization->id, (int) $target->id, $role, (int) $this->currentUser()->id);
        } catch (OrganizationException $e) {
            return $this->domainError($e);
        }

        return $this->json(['status' => 'ok', 'member' => $this->presentMembers([$membership])[0] ?? null]);
    }

    /**
     * POST organizations/{id}/members/{userUuid}/remove. Any member may remove
     * themselves (leave); removing someone else needs `members.manage`.
     */
    public function removeMember(string $identifier, string $userUuid): ResponseInterface
    {
        $self                      = $userUuid === (string) $this->currentUser()?->uuid;
        [$organization, , $denied] = $this->member($identifier, $self ? null : 'members.manage');
        if ($denied !== null) {
            return $denied;
        }

        $target = $this->findUserByUuid($userUuid);
        if (! $target instanceof User) {
            return $this->error(lang('AuthOrganizations.memberNotFound'), 404, 'not_found');
        }

        try {
            $this->repository()->removeMember($organization->id, (int) $target->id, (int) $this->currentUser()->id);
        } catch (OrganizationException $e) {
            return $this->domainError($e);
        }

        if ($self && service('organizationContext')->current()?->id === $organization->id) {
            service('organizationContext')->clear();
        }

        return $this->json(['status' => 'ok']);
    }

    /**
     * GET organizations/{id}/invitations: pending invitations.
     */
    public function invitations(string $identifier): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier, 'members.invite');
        if ($denied !== null) {
            return $denied;
        }

        $list = array_map(static fn ($invitation): array => $invitation->toPublicArray(), $this->repository()->pendingInvitations($organization->id));

        return $this->json(['status' => 'ok', 'invitations' => $list]);
    }

    /**
     * POST organizations/{id}/invitations {email, role?}
     */
    public function invite(string $identifier): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier, 'members.invite');
        if ($denied !== null) {
            return $denied;
        }

        $input = $this->input();
        $email = $input['email'] ?? null;
        $role  = $input['role'] ?? $this->roles()->defaultRole();
        if (! is_string($email) || ! is_string($role)) {
            return $this->error(lang('AuthOrganizations.invalidInput'), 422, 'invalid_input');
        }

        $actor = $this->currentUser();

        try {
            ['invitation' => $invitation, 'token' => $token] = $this->repository()->createInvitation($organization->id, $email, $role, (int) $actor->id);
        } catch (OrganizationException $e) {
            return $this->domainError($e);
        }

        if (! service('organizationInvitationMailer')->send($organization, $invitation, $token, $actor)) {
            // No usable invitation without its e-mail: withdraw it.
            $this->repository()->revokeInvitation($organization->id, (string) $invitation->uuid);

            return $this->error(lang('AuthOrganizations.invitationSendFailed'), 502, 'delivery_failed');
        }

        Events::trigger('organization-invitation-sent', $organization, $invitation);

        return $this->json(['status' => 'ok', 'invitation' => $invitation->toPublicArray()], 201);
    }

    /**
     * POST organizations/{id}/invitations/{uuid}/revoke
     */
    public function revokeInvitation(string $identifier, string $uuid): ResponseInterface
    {
        [$organization, , $denied] = $this->member($identifier, 'members.invite');
        if ($denied !== null) {
            return $denied;
        }

        try {
            $this->repository()->revokeInvitation($organization->id, $uuid, (int) $this->currentUser()->id);
        } catch (OrganizationException $e) {
            return $this->domainError($e);
        }

        return $this->json(['status' => 'ok']);
    }

    /**
     * GET organizations/invitations/accept?token=: describes the invitation
     * (organization name, role) without consuming it.
     */
    public function invitation(): ResponseInterface
    {
        if (($denied = $this->guard()) !== null) {
            return $denied;
        }

        $token      = $this->request->getGet('token');
        $invitation = is_string($token) ? $this->repository()->findPendingInvitation($token) : null;
        $org        = $invitation !== null ? $this->repository()->findById($invitation->organization_id) : null;
        if ($invitation === null || ! $org instanceof Organization) {
            return $this->error(lang('AuthOrganizations.invitationInvalid'), 404, 'invitation_invalid');
        }

        $matches = hash_equals($invitation->email, strtolower((string) $this->currentUser()->getEmail()));

        return $this->json([
            'status'       => 'ok',
            'organization' => ['name' => $org->name],
            'role'         => $invitation->role,
            'expires_at'   => (string) $invitation->expires_at,
            'email_match'  => $matches,
        ]);
    }

    /**
     * POST organizations/invitations/accept {token}: joins the organization.
     * The signed-in account must own the invited e-mail address.
     */
    public function acceptInvitation(): ResponseInterface
    {
        if (($denied = $this->guard()) !== null) {
            return $denied;
        }

        $token = $this->input()['token'] ?? null;
        if (! is_string($token) || $token === '') {
            return $this->error(lang('AuthOrganizations.invitationInvalid'), 404, 'invitation_invalid');
        }

        try {
            $membership = $this->repository()->acceptInvitation($token, $this->currentUser());
        } catch (OrganizationException $e) {
            return $this->domainError($e);
        }

        $organization = $this->repository()->findById($membership->organization_id);

        return $this->json([
            'status'       => 'ok',
            'message'      => lang('AuthOrganizations.invitationAccepted', [(string) $organization?->name]),
            'organization' => $organization?->toPublicArray(),
            'role'         => $membership->role,
        ]);
    }

    /**
     * Feature switch, authentication and body checks shared by every action.
     */
    protected function guard(): ?ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->error(lang('AuthOrganizations.disabled'), 404, 'not_found');
        }
        if (! $this->currentUser() instanceof User) {
            return $this->error(lang('Auth.notLoggedIn'), 401, 'unauthenticated');
        }
        if ($this->invalidJsonBody) {
            return $this->error(lang('AuthOrganizations.invalidInput'), 400, 'bad_request');
        }

        return null;
    }

    /**
     * Resolves the organization for an active member, checking a permission.
     *
     * @return array{0: null, 1: null, 2: ResponseInterface}|array{0: Organization, 1: OrganizationMembership, 2: null}
     */
    protected function member(string $identifier, ?string $permission = null): array
    {
        if (($denied = $this->guard()) !== null) {
            return [null, null, $denied];
        }

        $resolved = service('organizationContext')->resolveFor($this->currentUser(), $identifier);
        if ($resolved === null) {
            return [null, null, $this->error(lang('AuthOrganizations.notFound'), 404, 'not_found')];
        }

        [$organization, $membership] = $resolved;
        if ($permission !== null && ! $this->roles()->allows($membership->role, $permission)) {
            return [null, null, $this->error(lang('AuthOrganizations.forbidden'), 403, 'forbidden')];
        }

        return [$organization, $membership, null];
    }

    protected function currentUser(): ?User
    {
        return auth()->user();
    }

    protected function findUserByUuid(string $uuid): ?User
    {
        if (preg_match('/^[0-9a-f-]{36}$/i', $uuid) !== 1) {
            return null;
        }

        /** @var UserModel $users */
        $users = model(UserModel::class);

        /** @var User|null */
        return $users->where('uuid', strtolower($uuid))->first();
    }

    /**
     * @param list<OrganizationMembership> $memberships
     *
     * @return list<array<string, mixed>>
     */
    protected function presentMembers(array $memberships): array
    {
        if ($memberships === []) {
            return [];
        }

        /** @var UserModel $users */
        $users = model(UserModel::class);
        $ids   = array_map(static fn (OrganizationMembership $m): int => $m->user_id, $memberships);
        $byId  = [];

        /** @var UserIdentityModel $identities */
        $identities = model(UserIdentityModel::class);
        $emails     = array_column($identities->builder()
            ->select('user_id, secret')
            ->whereIn('user_id', $ids)
            ->where('type', IdentityType::EMAIL_PASSWORD->value)
            ->get()
            ->getResultArray(), 'secret', 'user_id');

        foreach ($users->whereIn('id', $ids)->findAll() as $user) {
            if (isset($emails[$user->id])) {
                $user->setEmail((string) $emails[$user->id]);
            }
            $byId[(int) $user->id] = $user;
        }

        $out = [];

        foreach ($memberships as $membership) {
            $user  = $byId[$membership->user_id] ?? null;
            $out[] = [
                'user'           => $user?->uuid,
                'username'       => $user?->username,
                'email'          => $user?->getEmail(),
                'role'           => $membership->role,
                'status'         => $membership->status,
                'managed'        => $membership->isManaged(),
                'managed_source' => $membership->managed_source,
                'joined_at'      => (string) ($membership->created_at ?? ''),
            ];
        }

        return $out;
    }

    /**
     * Request body as an array (JSON object or form fields), nested objects
     * decoded as arrays.
     *
     * @return array<string, mixed>
     */
    protected function input(): array
    {
        if ($this->request->is('json')) {
            $data = json_decode((string) $this->request->getBody(), true, 32);

            return is_array($data) ? $data : [];
        }

        return (array) $this->request->getPost();
    }

    protected function domainError(OrganizationException $e): ResponseInterface
    {
        [$status, $code] = match ($e->getCode()) {
            OrganizationException::LAST_OWNER          => [409, 'last_owner'],
            OrganizationException::OWNER_REQUIRED      => [403, 'owner_required'],
            OrganizationException::UNKNOWN_ROLE        => [422, 'unknown_role'],
            OrganizationException::ALREADY_MEMBER      => [409, 'already_member'],
            OrganizationException::NOT_MEMBER          => [404, 'not_found'],
            OrganizationException::SLUG_TAKEN          => [409, 'slug_taken'],
            OrganizationException::INVITATION_INVALID  => [404, 'invitation_invalid'],
            OrganizationException::INVITATION_MISMATCH => [403, 'invitation_email_mismatch'],
            OrganizationException::LIMIT_REACHED       => [429, 'limit_reached'],
            default                                    => [422, 'invalid_input'],
        };

        return $this->error($e->getMessage(), $status, $code);
    }

    /**
     * @param array<string, mixed> $data
     */
    protected function json(array $data, int $status = 200): ResponseInterface
    {
        return $this->authJsonResponse($data, $status);
    }

    protected function error(string $message, int $status, string $code): ResponseInterface
    {
        return $this->authJsonResponse(['status' => 'error', 'error' => $code, 'message' => $message], $status);
    }
}
