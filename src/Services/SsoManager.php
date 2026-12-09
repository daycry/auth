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
use CodeIgniter\HTTP\IncomingRequest;
use Config\Database;
use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationMembership;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserIdentity;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Daycry\Auth\Interfaces\SsoConnectionRepositoryInterface;
use Daycry\Auth\Interfaces\SsoManagerInterface;
use Daycry\Auth\Libraries\Sso\OidcClient;
use Daycry\Auth\Libraries\Sso\SamlServiceProvider;
use Daycry\Auth\Models\LoginModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\UserModel;
use Throwable;

/**
 * Default enterprise SSO orchestration.
 *
 * Account resolution after a verified assertion / ID token:
 *  1. the connection-scoped identity (`sso_<connection uuid>`, IdP subject);
 *  2. otherwise an existing account with the same e-mail, linked only when
 *     the e-mail is verified and its domain belongs to the connection;
 *  3. otherwise just-in-time provisioning (if enabled on the connection) of a
 *     password-less account with a managed (`sso`) membership.
 * Banned users and suspended memberships are refused. The final step is
 * `auth('session')->login($user)`, so post-login actions (2FA) and the MFA
 * policy still apply after SSO.
 */
class SsoManager implements SsoManagerInterface
{
    public const SESSION_FLOW      = 'auth_sso_flow';
    public const FLOW_LIFETIME     = 600;
    public const AUDIT_LOGIN       = 'sso.login';
    public const AUDIT_LINKED      = 'sso.user_linked';
    public const AUDIT_PROVISIONED = 'sso.user_provisioned';
    public const AUDIT_REFUSED     = 'sso.login_refused';

    public function enabled(): bool
    {
        return (bool) (setting('AuthOrganizations.enabled') ?? false)
            && (bool) (setting('AuthOrganizations.ssoEnabled') ?? false);
    }

    protected function connections(): SsoConnectionRepositoryInterface
    {
        return service('ssoConnectionRepository');
    }

    protected function organizations(): OrganizationRepositoryInterface
    {
        return service('organizationRepository');
    }

    protected function oidc(): OidcClient
    {
        return service('ssoOidcClient');
    }

    protected function saml(): SamlServiceProvider
    {
        return service('ssoSamlProvider');
    }

    protected function users(): UserModel
    {
        $provider = auth()->getProvider();
        if (! $provider instanceof UserModel) {
            throw new LogicException('Enterprise SSO requires Auth::$userProvider to be ' . UserModel::class . ' or a subclass.');
        }

        return $provider;
    }

    public function connectionForEmail(string $email): ?SsoConnection
    {
        if (! $this->enabled()) {
            return null;
        }

        $email = strtolower(trim($email));
        $at    = strrpos($email, '@');
        if ($at === false || strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            return null;
        }

        $connection = $this->connections()->findByDomain(substr($email, $at + 1));

        return $connection instanceof SsoConnection && $connection->enabled ? $connection : null;
    }

    public function enforcedConnectionFor(?string $email): ?SsoConnection
    {
        if ($email === null || $email === '') {
            return null;
        }

        $connection = $this->connectionForEmail($email);

        return $connection instanceof SsoConnection && $connection->enforce ? $connection : null;
    }

    public function requiresSso(User $user): bool
    {
        return $this->enabled() && $this->enforcedConnectionFor($user->getEmail()) instanceof SsoConnection;
    }

    public function begin(SsoConnection $connection, ?string $loginHint = null, ?string $returnTo = null): string
    {
        $this->assertUsable($connection);
        $config = $this->connections()->config($connection);
        $return = $this->localPath($returnTo);

        if ($connection->protocol === SsoConnection::PROTOCOL_OIDC) {
            $state    = bin2hex(random_bytes(32));
            $nonce    = bin2hex(random_bytes(32));
            $verifier = rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');
            $url      = $this->oidc()->authorizationUrl($config, $this->callbackUrl($connection), $state, $nonce, $verifier, $loginHint);

            $this->storeFlow($connection, ['state' => $state, 'nonce' => $nonce, 'verifier' => $verifier, 'return' => $return]);

            return $url;
        }

        ['url' => $url, 'requestId' => $requestId] = $this->saml()->login($connection, $config, $this->acsUrl($connection), $this->metadataUrl($connection), $return);
        $this->storeFlow($connection, ['request_id' => $requestId, 'return' => $return]);

        return $url;
    }

    public function completeOidc(SsoConnection $connection, array $query): array
    {
        $this->assertUsable($connection);
        $flow = $this->takeFlow($connection);
        if ($flow === null) {
            throw SsoException::failed('no pending OIDC flow for this browser session');
        }

        $state = $query['state'] ?? null;
        if (! is_string($state) || ! is_string($flow['state'] ?? null) || ! hash_equals($flow['state'], $state)) {
            throw SsoException::failed('state mismatch');
        }
        if (isset($query['error'])) {
            throw SsoException::failed('the IdP returned an error');
        }

        $config   = $this->connections()->config($connection);
        $metadata = $this->oidc()->metadata($config);
        $issuer   = $query['iss'] ?? null;
        if ($issuer !== null && (! is_string($issuer) || ! hash_equals((string) $config['issuer'], $issuer))) {
            throw SsoException::failed('iss parameter mismatch (RFC 9207)');
        }
        if ($issuer === null && $metadata['iss_parameter']) {
            throw SsoException::failed('iss parameter missing (RFC 9207)');
        }

        $code = $query['code'] ?? null;
        if (! is_string($code) || $code === '' || strlen($code) > 4096) {
            throw SsoException::failed('missing authorization code');
        }

        $claims = $this->oidc()->exchange($config, $code, $this->callbackUrl($connection), (string) $flow['verifier'], (string) $flow['nonce']);
        if (! $this->connections()->consume($connection, 'oidc:' . $flow['nonce'], (int) ($claims['exp'] ?? time() + 300))) {
            throw SsoException::failed('ID token replayed');
        }

        $emailClaim = (string) ($config['email_claim'] ?? 'email');
        $email      = is_string($claims[$emailClaim] ?? null) ? $claims[$emailClaim] : null;
        $verified   = ($claims['email_verified'] ?? false) === true || ($claims['email_verified'] ?? null) === 'true';
        $groups     = $this->stringList($claims[(string) ($config['groups_claim'] ?? 'groups')] ?? []);

        $user = $this->resolveUser($connection, $config, (string) $claims['sub'], $email, $verified, $groups);

        return ['user' => $this->signIn($connection, $user), 'redirect' => $flow['return'] ?? null];
    }

    public function completeSaml(SsoConnection $connection, ?string $relayState): array
    {
        $this->assertUsable($connection);
        $config    = $this->connections()->config($connection);
        $flow      = $this->takeFlow($connection);
        $requestId = is_array($flow) && is_string($flow['request_id'] ?? null) ? $flow['request_id'] : null;

        if ($requestId === null && ! (bool) ($config['allow_idp_initiated'] ?? false)) {
            throw SsoException::failed('unsolicited SAML response (IdP-initiated sign-in is disabled)');
        }

        $data = $this->saml()->process($connection, $config, $this->acsUrl($connection), $this->metadataUrl($connection), $requestId);
        if (! $this->connections()->consume($connection, 'saml:' . $data['assertionId'], $data['notOnOrAfter'])) {
            throw SsoException::failed('SAML assertion replayed');
        }
        if ($data['nameIdFormat'] === 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient') {
            throw SsoException::failed('transient NameIDs cannot identify an account');
        }

        $email = $this->firstValue($data['attributes'], $config['email_attribute'] ?? null);
        if ($email === null && $data['nameIdFormat'] === 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress') {
            $email = $data['nameId'];
        }
        $groups = $data['attributes'][(string) ($config['groups_attribute'] ?? 'groups')] ?? [];

        // A signed assertion from the connection's IdP vouches for addresses
        // of the connection's own domains (checked in resolveUser()).
        $user     = $this->resolveUser($connection, $config, $data['nameId'], $email, true, $this->stringList($groups));
        $redirect = $requestId !== null ? ($flow['return'] ?? null) : $this->localPath($relayState);

        return ['user' => $this->signIn($connection, $user), 'redirect' => $redirect];
    }

    public function metadata(SsoConnection $connection): string
    {
        $this->assertUsable($connection, false);
        if ($connection->protocol !== SsoConnection::PROTOCOL_SAML) {
            throw SsoException::failed('not a SAML connection');
        }

        return $this->saml()->metadata($connection, $this->connections()->config($connection), $this->acsUrl($connection), $this->metadataUrl($connection));
    }

    /**
     * Finds, links or provisions the account for a verified IdP identity.
     *
     * @param array<string, mixed> $config
     * @param list<string>         $groups
     *
     * @throws SsoException
     */
    protected function resolveUser(SsoConnection $connection, array $config, string $subject, ?string $email, bool $emailVerified, array $groups): User
    {
        $organization = $this->organizations()->findById($connection->organization_id) ?? throw SsoException::failed('organization deleted');
        $type         = IdentityType::ssoConnection((string) $connection->uuid);
        $email        = $email === null ? null : strtolower(trim($email));
        $ownsEmail    = $email !== null && $emailVerified && filter_var($email, FILTER_VALIDATE_EMAIL) !== false && $connection->ownsEmail($email);
        $identities   = $this->identities();
        $created      = false;

        /** @var UserIdentity|null $identity */
        $identity = $identities->where('type', $type)->where('secret', $subject)->first();

        if ($identity instanceof UserIdentity) {
            $user = $this->users()->findById($identity->user_id) ?? throw SsoException::failed('linked account no longer exists');
        } else {
            if (! $ownsEmail) {
                $this->refuse($organization, null, 'email not verified or outside the connection domains');
            }

            $user = $this->users()->findByCredentials(['email' => $email]);
            if ($user instanceof User) {
                if ($identities->where('user_id', $user->id)->where('type', $type)->countAllResults() > 0) {
                    // The account is already bound to another subject of this IdP.
                    $this->refuse($organization, (int) $user->id, 'account bound to a different IdP subject');
                }
                $this->assertNotBanned($organization, $user);
                // Link only once the sign-in is certain to be accepted.
                $this->assertMayJoin($organization, $connection, $user);
                $identities->insert(['user_id' => $user->id, 'type' => $type, 'secret' => $subject, 'name' => $email]);
                $this->audit(self::AUDIT_LINKED, $organization, $connection, (int) $user->id);
            } elseif ($connection->jit_provisioning) {
                $user    = $this->provision($organization, $connection, $type, $subject, (string) $email, $this->roleFor($connection, $config, $groups));
                $created = true;
                $this->audit(self::AUDIT_PROVISIONED, $organization, $connection, (int) $user->id);
            } else {
                $this->refuse($organization, null, 'no account and just-in-time provisioning is disabled');
            }
        }

        $this->assertNotBanned($organization, $user);

        if (! $created) {
            $this->ensureMembership($organization, $connection, $config, $user, $groups);
        }

        return $user;
    }

    /**
     * Refuses before any change when the account has no active membership and
     * cannot get one (suspended, or not a member without JIT).
     */
    protected function assertMayJoin(Organization $organization, SsoConnection $connection, User $user): void
    {
        $membership = $this->organizations()->membership($organization->id, (int) $user->id);

        if ($membership instanceof OrganizationMembership && ! $membership->isActive()) {
            $this->recordRefusal($organization, (int) $user->id, 'membership suspended');

            throw SsoException::refused(lang('AuthOrganizations.ssoSuspended'), 'membership suspended');
        }
        if (! $membership instanceof OrganizationMembership && ! $connection->jit_provisioning) {
            $this->refuse($organization, (int) $user->id, 'not a member and just-in-time provisioning is disabled');
        }
    }

    /**
     * Requires an active membership: adds one when JIT is enabled, applies the
     * group role mapping to memberships managed by SSO.
     *
     * @param array<string, mixed> $config
     * @param list<string>         $groups
     */
    protected function ensureMembership(Organization $organization, SsoConnection $connection, array $config, User $user, array $groups): void
    {
        $membership = $this->organizations()->membership($organization->id, (int) $user->id);

        $this->assertMayJoin($organization, $connection, $user);

        if (! $membership instanceof OrganizationMembership) {
            $this->organizations()->addMember($organization->id, (int) $user->id, $this->roleFor($connection, $config, $groups), ['managed' => false]);

            return;
        }

        $mapped = $this->mappedRole($config, $groups);
        if ($mapped !== null && $membership->isManaged() && $membership->managed_source === OrganizationMembership::SOURCE_SSO
            && $membership->role !== OrganizationRoles::OWNER && $membership->role !== $mapped) {
            $this->organizations()->setRole($organization->id, (int) $user->id, $mapped);
        }
    }

    /**
     * Creates the account, its SSO identity and the managed membership.
     */
    protected function provision(Organization $organization, SsoConnection $connection, string $type, string $subject, string $email, string $role): User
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
            $this->identities()->insert(['user_id' => $user->id, 'type' => $type, 'secret' => $subject, 'name' => $email]);
            $this->organizations()->addMember($organization->id, (int) $user->id, $role, ['managed' => true, 'managed_source' => OrganizationMembership::SOURCE_SSO]);
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        Events::trigger('sso-user-provisioned', $user, $organization, (string) $connection->uuid);

        return $user;
    }

    /**
     * Signs the user in through the session authenticator.
     */
    protected function signIn(SsoConnection $connection, User $user): User
    {
        $organization = $this->organizations()->findById($connection->organization_id) ?? throw SsoException::failed('organization deleted');

        auth('session')->login($user);
        session()->set((string) (setting('AuthOrganizations.contextSessionKey') ?? 'auth_organization'), $organization->id);
        $this->recordAttempt($connection, $user, true);
        $this->audit(self::AUDIT_LOGIN, $organization, $connection, (int) $user->id);
        Events::trigger('sso-login', $user, $organization, (string) $connection->uuid);

        return $user;
    }

    /**
     * The role for a new member: the first mapped IdP group, else the
     * connection default, else the organization default.
     *
     * @param array<string, mixed> $config
     * @param list<string>         $groups
     */
    protected function roleFor(SsoConnection $connection, array $config, array $groups): string
    {
        $roles = new OrganizationRoles();

        return $this->mappedRole($config, $groups)
            ?? ($connection->default_role !== null ? $roles->normalize($connection->default_role) : null)
            ?? $roles->defaultRole();
    }

    /**
     * @param array<string, mixed> $config
     * @param list<string>         $groups
     */
    protected function mappedRole(array $config, array $groups): ?string
    {
        $roles = new OrganizationRoles();

        foreach ((array) ($config['role_mapping'] ?? []) as $group => $role) {
            $role = $roles->normalize((string) $role);
            if ($role !== null && $role !== OrganizationRoles::OWNER && in_array((string) $group, $groups, true)) {
                return $role;
            }
        }

        return null;
    }

    protected function assertNotBanned(Organization $organization, User $user): void
    {
        if ($user->isBanned()) {
            $this->recordRefusal($organization, (int) $user->id, 'banned');

            throw SsoException::refused($user->getBanMessage() ?? lang('Auth.bannedUser'), 'banned');
        }
    }

    /**
     * @throws SsoException
     */
    protected function refuse(Organization $organization, ?int $userId, string $reason): never
    {
        $this->recordRefusal($organization, $userId, $reason);

        throw SsoException::refused(lang('AuthOrganizations.ssoNotProvisioned'), $reason);
    }

    protected function recordRefusal(Organization $organization, ?int $userId, string $reason): void
    {
        service('auditLogger')->record(self::AUDIT_REFUSED, $userId, ['organization' => $organization->uuid, 'reason' => $reason]);
    }

    protected function assertUsable(SsoConnection $connection, bool $mustBeEnabled = true): void
    {
        if (! $this->enabled() || ($mustBeEnabled && ! $connection->enabled)) {
            throw SsoException::failed('SSO or the connection is disabled');
        }
        if ($connection->protocol === SsoConnection::PROTOCOL_SAML && ! SamlServiceProvider::available()) {
            throw SsoException::samlUnavailable();
        }
    }

    /**
     * @param array<string, mixed> $data
     */
    protected function storeFlow(SsoConnection $connection, array $data): void
    {
        session()->set(self::SESSION_FLOW, $data + [
            'connection' => (string) $connection->uuid,
            'protocol'   => $connection->protocol,
            'created'    => time(),
        ]);
    }

    /**
     * Removes and returns the pending flow when it belongs to the connection
     * and has not expired (single use).
     *
     * @return array<string, mixed>|null
     */
    protected function takeFlow(SsoConnection $connection): ?array
    {
        $flow = session(self::SESSION_FLOW);
        session()->remove(self::SESSION_FLOW);

        if (! is_array($flow)
            || ! is_string($flow['connection'] ?? null)
            || ! hash_equals((string) $connection->uuid, $flow['connection'])
            || ($flow['protocol'] ?? null) !== $connection->protocol
            || (int) ($flow['created'] ?? 0) + self::FLOW_LIFETIME < time()) {
            return null;
        }

        return $flow;
    }

    /**
     * Accepts only a local absolute path (`/dashboard`), never a URL,
     * protocol-relative path or backslash trick.
     */
    public function localPath(?string $path): ?string
    {
        if ($path === null || $path === '' || strlen($path) > 1024) {
            return null;
        }
        if ($path[0] !== '/' || str_starts_with($path, '//') || str_contains($path, '\\') || preg_match('/[\x00-\x1F\x7F]/', $path) === 1) {
            return null;
        }

        return $path;
    }

    protected function callbackUrl(SsoConnection $connection): string
    {
        return url_to('sso-oidc-callback', (string) $connection->uuid);
    }

    protected function acsUrl(SsoConnection $connection): string
    {
        return url_to('sso-saml-acs', (string) $connection->uuid);
    }

    protected function metadataUrl(SsoConnection $connection): string
    {
        return url_to('sso-saml-metadata', (string) $connection->uuid);
    }

    protected function identities(): UserIdentityModel
    {
        /** @var UserIdentityModel */
        return model(UserIdentityModel::class);
    }

    protected function recordAttempt(SsoConnection $connection, User $user, bool $success): void
    {
        $request = service('request');

        /** @var LoginModel $logins */
        $logins = model(LoginModel::class);
        $logins->recordLoginAttempt(
            IdentityType::ssoConnection((string) $connection->uuid),
            (string) ($user->getEmail() ?? $user->username),
            $success,
            $request instanceof IncomingRequest ? $request->getIPAddress() : null,
            $request instanceof IncomingRequest ? (string) $request->getUserAgent() : null,
            $user->id,
        );
    }

    protected function audit(string $event, Organization $organization, SsoConnection $connection, ?int $userId): void
    {
        service('auditLogger')->record($event, $userId, ['organization' => $organization->uuid, 'connection' => $connection->uuid]);
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    protected function firstValue(array $attributes, mixed $name): ?string
    {
        if (! is_string($name) || $name === '') {
            return null;
        }

        $value = $attributes[$name][0] ?? null;

        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * @return list<string>
     */
    protected function stringList(mixed $value): array
    {
        $value = is_string($value) ? [$value] : $value;
        if (! is_array($value)) {
            return [];
        }

        return array_values(array_filter(array_slice($value, 0, 200), static fn ($item): bool => is_string($item) && $item !== '' && strlen($item) <= 255));
    }

    protected function usernameFrom(string $email): string
    {
        $local = preg_replace('/[^a-z0-9._-]/', '', strtolower(explode('@', $email)[0])) ?? '';

        return substr($local === '' ? 'user' : $local, 0, 30) . '_' . bin2hex(random_bytes(3));
    }
}
