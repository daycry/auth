# Organizations (multi-tenancy)

Organizations group users into tenants. Each member has an **organization
role** that grants **organization-scoped permissions**. This layer is separate
from the global RBAC (groups and permissions of `Authorizable`): a global
`admin` group is not an organization admin, and an organization owner gets no
global permission.

The feature is **opt-in**. With `AuthOrganizations::$enabled = false` (the
default):

- `auth()->routes()` registers no `organizations` route, and the controller
  answers 404 even if you add the routes yourself;
- the `organization` filter answers 404;
- `$user->organizations()` returns `[]` and the other `HasOrganizations`
  methods report no membership, without any database query;
- data export and the other flows are unchanged.

Enterprise SSO ([33](33-enterprise-sso.md)) and SCIM ([34](34-scim.md)) build
on organizations and need this switch too.

## Setup

1. Run the migrations (`php spark migrate --all`). They create
   `auth_organizations`, `auth_organization_users` and
   `auth_organization_invitations` (and the SSO/SCIM tables). Names are
   configurable in `Config\Auth::$tables` (`organizations`,
   `organization_users`, `organization_invitations`, `sso_connections`,
   `sso_domains`, `sso_replay`, `scim_tokens`).
2. Enable the feature in `app/Config/AuthOrganizations.php` (extend
   `Daycry\Auth\Config\AuthOrganizations`) or at runtime with
   `setting('AuthOrganizations.enabled', true)`.

## Configuration

| Property | Default | Meaning |
|---|---|---|
| `$enabled` | `false` | Master switch for organizations, SSO and SCIM. |
| `$roles` | `owner`, `admin`, `member` | Role name => permissions. Wildcards as in the global RBAC: `*`, `members.*`. Case-insensitive. |
| `$defaultRole` | `member` | Role of accepted invitations without a role, SCIM and SSO members. |
| `$invitationLifetime` | `7 * DAY` | Seconds an invitation stays valid. |
| `$allowUserCreateOrganizations` | `false` | Whether `POST organizations` is open to any signed-in user (who becomes owner). |
| `$maxOrganizationsPerUser` | `5` | Organizations a user may own through that endpoint (`0` = unlimited). |
| `$maxPendingInvitations` | `100` | Pending invitations per organization (`0` = unlimited). |
| `$contextHeader` | `X-Organization` | Header naming the current organization for API clients. |
| `$contextSessionKey` | `auth_organization` | Session key of the current organization. |
| `$ssoEnabled`, `$scimEnabled`, `$scimMaxResults`, `$scimRateLimit` | | See [SSO](33-enterprise-sso.md) and [SCIM](34-scim.md). |

### Built-in roles and permissions

| Role | Permissions |
|---|---|
| `owner` | `*` |
| `admin` | `organization.view`, `organization.update`, `members.*` |
| `member` | `organization.view`, `members.view` |

Permissions used by the library: `organization.view`, `organization.update`,
`organization.delete`, `members.view`, `members.invite`, `members.manage`
(role changes, removing members). Add your own (`projects.create`, ...) to the
roles and check them in your code.

### Owner rules

- Only an active **owner** can grant the owner role, invite an owner, or
  change, suspend or remove an owner.
- An organization never loses its **last active owner**: demoting,
  suspending or removing them fails (`OrganizationException::LAST_OWNER`, HTTP
  409). Promote another owner first. The check locks the organization row so
  two concurrent demotions cannot both succeed.
- The CLI acts as a trusted operator: it may manage owners but is bound by the
  last-owner rule too.

## Using organizations in code

```php
$repo = service('organizationRepository');

$org = $repo->create(['name' => 'Acme Inc'], $owner);        // slug "acme-inc"
$repo->addMember($org->id, $user->id, 'admin');
$repo->setRole($org->id, $user->id, 'member', actorId: $owner->id);
$repo->removeMember($org->id, $user->id, $owner->id);

$user->organizations();                         // active memberships
$user->organizationRole('acme-inc');            // 'member' | null (entity, id, uuid or slug)
$user->belongsToOrganization($org);
$user->canInOrganization($org, 'members.invite');
```

Organizations are addressed by `uuid` (UUID v7) or `slug` (lowercase letters,
digits, dashes; never shaped like a UUID). Slugs of deleted organizations stay
reserved. Suspended memberships count as "not a member" everywhere.

### The current organization

`service('organizationContext')` resolves the organization of the request:

1. one set during the request (`->set($org)`, which also remembers it in the
   session for the session authenticator);
2. otherwise the `X-Organization` header (uuid or slug), for API clients;
3. otherwise the session value.

Only an **active membership of the authenticated user** is accepted, and it is
re-checked on every request. A header naming a foreign organization resolves
to nothing; it never falls back to the session value.

```php
$org        = service('organizationContext')->current();
$membership = service('organizationContext')->membership();
```

### The `organization` filter

```php
$routes->group('app', ['filter' => 'organization'], ...);                        // any active member
$routes->get('billing', 'Billing::index', ['filter' => 'organization:billing.view']);
$routes->get('t/(:segment)/settings', 'Settings::index', ['filter' => 'organization:segment=2,organization.update']);
```

- `segment=N` takes the organization from URI segment N (not remembered in
  the session); otherwise the context (header/session) is used.
- **404** when the feature is disabled, no organization resolves, or the user
  is not an active member: the same answer as an unknown organization, so the
  filter never reveals which organizations exist.
- **403** when the member's role grants none of the listed permissions.
- Unauthenticated requests go to the login page (session) or get 401.

## Invitations

An invitation is bound to an e-mail address and a role. The raw token is
e-mailed once; only its SHA-256 hash is stored. It is single use (accepting it
flips `accepted_at` with a conditional update), expires after
`$invitationLifetime`, and a new invitation for the same address replaces the
pending one. Accepting requires a **signed-in account whose e-mail matches the
invitation**; an existing membership is never changed by accepting.

The e-mail is rendered from `Auth::$views['organization-invitation-email']`
and sent through `service('emailDelivery')`. Replace
`service('organizationInvitationMailer')`
(`OrganizationInvitationMailerInterface`) to change the template, the link or
the transport. If delivery fails the invitation is withdrawn and the endpoint
answers 502.

## JSON endpoints

Registered by `auth()->routes()` when enabled, behind the `chain` filter (session,
access token or JWT) and the default `rates:auth` route filter. Browser
clients keep CSRF protection.

| Method | Path | Permission |
|---|---|---|
| GET | `organizations` | signed in (lists your organizations and roles) |
| POST | `organizations` `{name, slug?}` | `allowUserCreateOrganizations` |
| GET | `organizations/{id}` | `organization.view` |
| POST | `organizations/{id}` `{name?, slug?, settings?}` | `organization.update` |
| POST | `organizations/{id}/delete` | `organization.delete` |
| POST | `organizations/{id}/switch` | member (sets the current organization) |
| GET | `organizations/{id}/members?page=&per_page=` | `members.view` |
| POST | `organizations/{id}/members/{userUuid}/role` `{role}` | `members.manage` (+ owner rules) |
| POST | `organizations/{id}/members/{userUuid}/remove` | `members.manage`, or yourself (leave) |
| GET | `organizations/{id}/invitations` | `members.invite` |
| POST | `organizations/{id}/invitations` `{email, role?}` | `members.invite` |
| POST | `organizations/{id}/invitations/{uuid}/revoke` | `members.invite` |
| GET | `organizations/invitations/accept?token=` | signed in (describes the invitation) |
| POST | `organizations/invitations/accept` `{token}` | signed in with the invited e-mail |

`{id}` is the uuid or slug. Errors: `{"status":"error","error":"<code>","message":"..."}`
with 404 `not_found`, 403 `forbidden`/`owner_required`/`invitation_email_mismatch`,
409 `last_owner`/`already_member`/`slug_taken`, 422 `invalid_input`/`unknown_role`,
429 `limit_reached`, 400 for a malformed JSON body.

## CLI

```bash
php spark auth:org create "Acme Inc" --slug acme -e owner@acme.com
php spark auth:org list
php spark auth:org add-user acme -e jane@acme.com --role admin
php spark auth:org set-role acme member -e jane@acme.com
php spark auth:org remove-user acme -e jane@acme.com
```

## Events and audit

| Event | Arguments |
|---|---|
| `organization-created` | `Organization`, `?User $owner` |
| `organization-deleted` | `Organization` |
| `organization-member-added` | `Organization`, `int $userId`, `string $role` |
| `organization-member-removed` | `Organization`, `int $userId` |
| `organization-member-role-changed` | `Organization`, `int $userId`, `string $from`, `string $to` |
| `organization-member-status-changed` | `Organization`, `int $userId`, `string $status` |
| `organization-invitation-sent` | `Organization`, `OrganizationInvitation` (fired by the endpoint) |
| `organization-invitation-accepted` | `Organization`, `User`, `OrganizationInvitation` |

Audit entries (`organization.created`, `organization.updated`,
`organization.deleted`, `organization.member_added`,
`organization.member_removed`, `organization.role_changed`,
`organization.member_status_changed`, `organization.invitation_sent`,
`organization.invitation_accepted`, `organization.invitation_revoked`) carry
the organization uuid, never tokens.

## GDPR

- `userDataExporter` adds an `organizations` section (while enabled): role,
  status, managed flag, SCIM `externalId` and organization profile.
- `userAnonymizer` removes the user's memberships and every invitation sent to
  their e-mail. An organization whose **only** member is erased is deleted with
  them. Erasing the **last owner of an organization that still has members is
  refused** (`OrganizationException::LAST_OWNER`; nothing is changed): transfer
  ownership first (`auth:org set-role`), then retry. Self-service deletion
  shows its generic failure message in that case.

## Extension points

| Service | Interface / class |
|---|---|
| `organizationRepository` | `OrganizationRepositoryInterface` (`Models\OrganizationRepository`) |
| `organizationContext` | `Services\OrganizationContext` |
| `organizationInvitationMailer` | `OrganizationInvitationMailerInterface` |

Protected hooks: `OrganizationController::member()`, `guard()`, `domainError()`;
`OrganizationFilter::notFound()`, `redirectToDeniedUrl()`, `parseArguments()`;
`OrganizationRepository::assertOwnerGuard()`, `guardedChange()`.
