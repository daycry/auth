# SCIM 2.0 provisioning (RFC 7643 / RFC 7644)

An organization's identity provider (Okta, Microsoft Entra ID, OneLogin,
JumpCloud, ...) can create, update, suspend and remove the organization's
members automatically through SCIM 2.0.

Opt-in: both `AuthOrganizations::$enabled` and `$scimEnabled` must be true.
Otherwise the `scim/v2` routes are not registered and every endpoint answers
404.

## Setup

1. Enable organizations and SCIM, run the migrations.
2. Exempt SCIM from CSRF in `app/Config/Filters.php` (machine-to-machine,
   bearer-token authenticated):

   ```php
   'csrf' => ['except' => ['scim/v2/*', 'sso/saml/*/acs']],
   ```

3. Issue a token for the organization. It is printed **once**; only its
   SHA-256 hash is stored:

   ```bash
   php spark auth:org scim-token acme --name "Okta"
   php spark auth:org scim-tokens acme        # list (no secrets)
   php spark auth:org scim-revoke acme <id>   # revoke
   ```

4. In the IdP, set the SCIM base URL to `https://your-app/scim/v2`, the
   authentication to "HTTP header / Bearer token", and `userName` to the
   user's e-mail address.

A token is scoped to **exactly one organization**. Tokens of a deleted
organization stop working.

## Throttling

The `scim` route group opts out of the global `rates:auth` route filter
(`Auth::$routeFilters['scim'] = false`; add that key if your application
publishes its own `Config\Auth`). The controller throttles instead:

- each token: `AuthOrganizations::$scimRateLimit` requests per minute
  (default 600);
- invalid tokens: 20 per minute per client IP, then `429` with `Retry-After`.

## Endpoints

All responses use `Content-Type: application/scim+json` and
`Cache-Control: no-store`. Errors follow RFC 7644 §3.12:
`{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidPath","detail":"..."}`.

| Method | Path | Notes |
|---|---|---|
| GET | `ServiceProviderConfig`, `ResourceTypes[/{id}]`, `Schemas[/{id}]` | Discovery (token required). |
| GET | `Users?filter=&startIndex=&count=` | Members of the organization. |
| POST | `Users` | Create or link a member (201 + `Location`). |
| GET / PUT / PATCH / DELETE | `Users/{id}` | `id` = the account uuid. DELETE answers 204. |
| GET | `Groups?filter=&excludedAttributes=members` | Organization roles. |
| GET / PATCH | `Groups/{id}` | `id` = the role name. Membership changes only. |

Filters: `userName eq "..."`, `emails eq "..."`/`emails.value eq "..."`,
`externalId eq "..."` and `id eq "..."` for Users; `displayName eq "..."` and
`id eq "..."` for Groups. Other filters answer `400 invalidFilter`.
`startIndex` is 1-based; `count` is capped by `$scimMaxResults` (default 100);
`count=0` returns only `totalResults`. Bulk, sorting, ETags and password
changes are not supported (advertised in `ServiceProviderConfig`).

## Attribute mapping

| SCIM attribute | Stored in | Notes |
|---|---|---|
| `id` | user `uuid` | read-only |
| `userName`, `emails` | the login e-mail of the account | must be an e-mail address; a primary `emails` entry wins over `userName` |
| `externalId` | the membership | per organization, unique within it |
| `name.*`, `displayName` | the membership profile | per organization, never the global account |
| `active` | membership status | `true` = active, `false` = suspended |
| `groups` | membership role | read-only on Users; change it through Groups |

## Isolation and account ownership

These rules are security critical:

- A token sees **only members of its organization**. Another organization's
  member answers `404` exactly like an unknown id, also through filters.
- `POST Users` for an e-mail that **already has an account** links that
  account as a member **without taking it over**: no password reset, no
  profile, e-mail or status change. The membership is **unmanaged**.
- `POST Users` for a new e-mail creates a password-less, active account (added
  to `Auth::$defaultGroup`) with a **managed** membership (`managed_source =
  scim`). Its owners sign in through SSO, a magic link or a password reset.
- A managed membership can change the global e-mail address when it is the
  account's only organization membership. Otherwise the response shows the
  existing address and `scim.unmanaged_change_ignored` is audited.
- `active=false` suspends the membership, and `DELETE` removes it. Both end
  device sessions, remember-me cookies, JWTs (token version) and access tokens
  when the account belongs exclusively to this organization and its membership
  is managed. Shared and unmanaged accounts retain their global sessions.
- The last owner of the organization can be neither suspended nor removed
  (`400 mutability`). Owners are never changed through Groups.

## Groups (roles)

Each User or Group PATCH applies its database changes in one transaction.

Every configured role except `owner` is a SCIM group. Membership PATCH
operations change the member's role:

- `add` / `replace` with `path: "members"` and `value: [{"value": "<user id>"}]`
  sets the role of those members (`replace` moves the role's other members to
  the default role);
- `remove` with `path: "members[value eq \"<user id>\"]"` (or `path: "members"`
  and a value list, or no value for everyone) moves them to the default role;
  removing from the default role itself is a no-op;
- an id that is not a member of the organization answers `400 invalidValue`;
- renaming a group answers `400 mutability`. Groups cannot be created or
  deleted.

## PATCH

`schemas` must contain `urn:ietf:params:scim:api:messages:2.0:PatchOp` and
`Operations` must be a non-empty list (at most 100). Operations: `add`,
`replace`, `remove` (case-insensitive, as sent by Entra ID). Supported paths:
`active`, `externalId`, `displayName`, `name`, `name.givenName`,
`name.familyName`, `name.formatted`, `name.middleName`, `userName`, `emails`,
`emails[type eq "work"].value`, `emails[primary eq true].value`, optionally
prefixed by the core User schema URN. An operation without `path` takes an
object of those attributes (`"name.givenName"` keys included). `active` also
accepts the strings `"True"`/`"False"`.

Errors: unknown operation or malformed body `400 invalidSyntax`, unsupported
path (including enterprise-extension attributes: remove them from the IdP
mapping) `400 invalidPath`, wrong value type `400 invalidValue`, removing
`active`/`userName`/`emails` `400 mutability`, `remove` without path
`400 noTarget`. A rejected request changes nothing.

## Events and audit

| Event | Arguments |
|---|---|
| `scim-user-created` / `scim-user-linked` | `Organization`, `User` |
| `scim-user-updated` | `Organization`, `User` |
| `scim-user-deactivated` / `scim-user-reactivated` | `Organization`, `User`, `bool $managed` |
| `scim-user-deleted` | `Organization`, `int $userId`, `bool $managed` |
| `scim-group-updated` | `Organization`, `string $role` |

Audit entries (`scim.user_created`, `scim.user_linked`, `scim.user_updated`,
`scim.user_suspended`, `scim.user_reactivated`, `scim.user_removed`,
`scim.group_updated`, `scim.unmanaged_change_ignored`, `scim.token_issued`,
`scim.token_revoked`) carry the organization and token uuids; the membership
changes are also audited as `organization.*`.

## Extension points

| Service | Interface |
|---|---|
| `scimProvisioner` | `ScimProvisionerInterface` (`Services\ScimProvisioner`) |
| `scimTokenRepository` | `ScimTokenRepositoryInterface` |

Protected hooks of `ScimProvisioner`: `applyPath()`, `apply()`,
`createAccount()`, `terminateSessions()`, `userResource()`, `groupResource()`.

The request parser normalizes pagination, filters, PATCH operations and member
references before the provisioner applies organization membership rules.
