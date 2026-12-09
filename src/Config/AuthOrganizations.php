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

namespace Daycry\Auth\Config;

use CodeIgniter\Config\BaseConfig;

/**
 * Organizations (multi-tenancy), enterprise SSO and SCIM provisioning.
 *
 * Everything here is opt-in: with `$enabled = false` (the default) no route of
 * these features is registered, every endpoint answers 404, the `organization`
 * filter answers 404 and the `HasOrganizations` user methods report no
 * membership without touching the database.
 *
 * The organization roles are independent from the global RBAC (groups and
 * permissions of `Authorizable`): a global `admin` is not an organization
 * admin, and an organization owner gains no global permission.
 */
class AuthOrganizations extends BaseConfig
{
    /**
     * --------------------------------------------------------------------
     * Organizations
     * --------------------------------------------------------------------
     * Master switch for organizations, their invitations, enterprise SSO and
     * SCIM. Off by default.
     */
    public bool $enabled = false;

    /**
     * Organization roles => organization-scoped permissions.
     *
     * Permissions use the same `scope.action` vocabulary and wildcards as the
     * global RBAC: `*` grants everything and `members.*` covers `members.invite`.
     * Matching is case-insensitive. The built-in permissions are:
     *
     *  - `organization.view`, `organization.update`, `organization.delete`
     *  - `members.view`, `members.invite`, `members.manage` (role changes,
     *    removal, revoking invitations)
     *  - `sso.manage`, `scim.manage` (reserved for application screens; the
     *    library manages connections and SCIM tokens from the CLI)
     *
     * Applications may add their own permissions (`projects.create`, ...)
     * and check them with `$user->canInOrganization($org, 'projects.create')`
     * or the `organization:projects.create` filter.
     *
     * The `owner` role is special: only an owner may grant, change or remove
     * the owner role, and the last owner of an organization can never be
     * removed, demoted or suspended.
     *
     * @var array<string, list<string>>
     */
    public array $roles = [
        'owner'  => ['*'],
        'admin'  => ['organization.view', 'organization.update', 'members.*'],
        'member' => ['organization.view', 'members.view'],
    ];

    /**
     * Role given to accepted invitations without an explicit role, to SCIM
     * provisioned members and to SSO just-in-time members (unless the
     * connection sets its own default). Must be a key of `$roles`.
     */
    public string $defaultRole = 'member';

    /**
     * Seconds an invitation link stays valid.
     */
    public int $invitationLifetime = 7 * DAY;

    /**
     * Whether any signed-in user may create an organization through the
     * `POST organizations` endpoint (they become its owner). When false,
     * organizations are created from the CLI (`php spark auth:org create`) or
     * your own code through `service('organizationRepository')`.
     */
    public bool $allowUserCreateOrganizations = false;

    /**
     * Maximum number of organizations a user may create through the endpoint
     * (organizations they currently own). 0 = unlimited.
     */
    public int $maxOrganizationsPerUser = 5;

    /**
     * Maximum number of pending (unexpired, unaccepted) invitations per
     * organization. Bounds e-mail abuse by a compromised admin. 0 = unlimited.
     */
    public int $maxPendingInvitations = 100;

    /**
     * Request header carrying the current organization (uuid or slug) for
     * API clients. Only memberships of the authenticated user are accepted.
     */
    public string $contextHeader = 'X-Organization';

    /**
     * Session key holding the current organization id for the session
     * authenticator.
     */
    public string $contextSessionKey = 'auth_organization';

    /**
     * --------------------------------------------------------------------
     * Enterprise SSO (SAML 2.0 / OIDC per organization)
     * --------------------------------------------------------------------
     * Requires `$enabled`. Registers the `sso` route group. Connections are
     * managed with `php spark auth:sso` or `service('ssoConnectionRepository')`.
     */
    public bool $ssoEnabled = false;

    /**
     * --------------------------------------------------------------------
     * SCIM 2.0 provisioning (RFC 7643 / RFC 7644)
     * --------------------------------------------------------------------
     * Requires `$enabled`. Registers the `scim/v2` route group. Tokens are
     * issued with `php spark auth:org scim-token <organization>`.
     */
    public bool $scimEnabled = false;

    /**
     * Largest SCIM page (`count`) and the advertised `filter.maxResults`.
     */
    public int $scimMaxResults = 100;

    /**
     * Requests per minute allowed for each SCIM token. Invalid tokens are
     * throttled separately per client IP. The SCIM route group opts out of
     * the global `rates:auth` route filter (`Auth::$routeFilters['scim']`).
     */
    public int $scimRateLimit = 600;
}
