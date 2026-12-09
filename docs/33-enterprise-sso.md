# Enterprise SSO (SAML 2.0 and OIDC per organization)

An organization can sign its people in through its own identity provider
(Okta, Microsoft Entra ID, Google Workspace, Keycloak, ADFS, ...). Each
**connection** belongs to one [organization](32-organizations.md), speaks
**SAML 2.0** or **OpenID Connect**, and owns one or more verified e-mail
**domains**.

Opt-in: both `AuthOrganizations::$enabled` and `$ssoEnabled` must be true.
Otherwise the `sso` routes are not registered, the controller answers 404 and
password sign-in is never affected.

## Setup

1. Enable organizations and SSO, run the migrations.
2. SAML only: `composer require onelogin/php-saml:^4` (an optional dependency;
   without it SAML connections fail with a clear message, OIDC keeps working).
3. Exempt the SAML ACS from CSRF (the IdP posts it from another site) in
   `app/Config/Filters.php`:

   ```php
   public array $globals = [
       'before' => [
           'csrf' => ['except' => ['sso/saml/*/acs', 'scim/v2/*']],
       ],
   ];
   ```

4. Create the connection with the CLI. Settings are read from a JSON file (so
   secrets never reach the shell history) and stored encrypted with
   `service('encrypter')`:

   ```bash
   php spark auth:sso create acme --protocol oidc --name "Okta" \
       --domains acme.com,acme.io --config okta.json --enabled --jit
   ```

   The command prints the redirect URI (OIDC) or the ACS and metadata URLs
   (SAML) to register at the IdP.

Only the operator running the CLI (or your code through
`service('ssoConnectionRepository')`) can assign domains: a domain belongs to
at most one connection (database UNIQUE key). Verify the organization really
controls a domain before adding it.

## Connection settings

| Option (CLI flag / repository key) | Meaning |
|---|---|
| `enabled` | The connection is usable. |
| `jit_provisioning` (`--jit`) | Create accounts and memberships on first sign-in. |
| `default_role` (`--role`) | Role of new members (never `owner`; default: the organization default). |
| `enforce` (`--enforce`) | Members of the domains must use SSO (see below). |

### OIDC (`okta.json`)

```json
{
  "issuer": "https://acme.okta.com",
  "client_id": "0oa...",
  "client_secret": "...",
  "token_auth_method": "client_secret_basic",
  "scopes": ["openid", "email", "profile", "groups"],
  "algorithms": ["RS256", "ES256"],
  "groups_claim": "groups",
  "role_mapping": {"Acme-Admins": "admin"}
}
```

Endpoints come from `{issuer}/.well-known/openid-configuration` (HTTPS,
cached one hour, its `issuer` must match exactly) unless
`authorization_endpoint`, `token_endpoint` and `jwks_uri` are all given.
Every endpoint must be HTTPS.

The flow is authorization code with **PKCE S256**, **state** and **nonce**
(bound to the browser session, single use, 10 minutes). The callback checks
the RFC 9207 **`iss`** parameter when present (and requires it when the
discovery document advertises `authorization_response_iss_parameter_supported`).
The ID token is verified with `Jws::verifyWithProvider()` against the
`jwks_uri` keys (`service('jwksProvider')`, RS/ES only, never `none`/HMAC),
then `iss`, `aud`, `azp` (required when there are several audiences), `exp`,
`nbf`, `iat` and `nonce` are checked; each nonce is accepted once (replay
cache). An e-mail is used for linking only when `email_verified` is true.

### SAML (`idp.json`)

```json
{
  "idp_entity_id": "http://www.okta.com/exk...",
  "idp_sso_url": "https://acme.okta.com/app/.../sso/saml",
  "idp_x509cert": "MIIDpDCCAoygAwIBAgIG...",
  "email_attribute": "email",
  "groups_attribute": "groups",
  "role_mapping": {"Acme-Admins": "admin"},
  "allow_idp_initiated": false
}
```

Optional: `idp_x509cert_multi` (certificate rollover), `sp_entity_id`
(default: the metadata URL), `sp_x509cert` + `sp_private_key` (sign
AuthnRequests), `name_id_format` (default persistent), `given_name_attribute`,
`family_name_attribute`.

The SP is always **strict**: the assertion must be **signed** by a configured
IdP certificate (deprecated algorithms rejected), the XML must validate
against the SAML schema, and the issuer, **audience** (SP entity id),
**Destination**, **Recipient**, `NotBefore`/`NotOnOrAfter` and
**`InResponseTo`** (the AuthnRequest id stored for the browser session) must
match. The destination checks compare with the canonical ACS URL built from
your `baseURL`, never with Host headers. Each assertion id is accepted once
(replay cache, kept until it expires). Transient NameIDs are refused (they
cannot identify an account); use persistent ones.

**SP-initiated only.** An unsolicited response is refused unless the
connection sets `allow_idp_initiated: true`. Enabling it trades away the
request binding: any valid assertion of that IdP can be posted to the ACS
(login CSRF, replay within the validity window is still blocked). Keep it off
unless your IdP requires it. A `RelayState` is only ever used as a local path
(`/dashboard`); URLs and `//host` values are ignored.

Because session cookies default to `SameSite=Lax`, the IdP's cross-site POST
to the ACS arrives without the session cookie. The ACS then answers with a
small page that re-posts the response to itself from your own site (one click
without JavaScript), which carries the cookie and finds the pending request.

`GET sso/saml/{id}/metadata` publishes the SP metadata for the IdP admin.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `sso/login` | E-mail form (`?email=` performs discovery directly). |
| POST | `sso/login` `{email}` | Discovery: redirects to the domain's IdP. |
| GET | `sso/{connection}` | Start with a known connection (`?return=/path`). |
| GET | `sso/oidc/{connection}/callback` | OIDC redirect URI. |
| POST | `sso/saml/{connection}/acs` | SAML ACS (CSRF-exempt). |
| GET | `sso/saml/{connection}/metadata` | SAML SP metadata. |

Discovery never looks up accounts. An unknown domain and a disabled
connection get the same answer (`ssoUnavailable`), so only domain-level
information is visible; a known domain is redirected to its IdP. JSON clients
(`Accept: application/json`) get `{"status":"redirect","redirect":...}` or
`{"status":"unavailable"}`. The default `rates:auth` route filter applies.

## Account resolution

After a verified assertion / ID token:

1. the **connection-scoped identity** (`IdentityType::ssoConnection($uuid)`,
   the IdP subject) finds the account;
2. otherwise an **existing account with the same e-mail is linked**, only if
   the e-mail is verified and its **domain belongs to this connection** (an
   account already linked to another subject of the same connection is
   refused);
3. otherwise, with **JIT** enabled, a password-less account is created with a
   **managed** membership (`managed_source = sso`) and the mapped or default
   role; without JIT the sign-in is refused (`ssoNotProvisioned`).

An e-mail outside the connection's domains is never linked nor provisioned.
**Banned** users and **suspended** memberships are refused. A refused sign-in
changes nothing (no identity is linked). With JIT, an existing account without
a membership gets an unmanaged one.

`role_mapping` maps IdP groups to roles for new members, and keeps the role of
SSO-managed memberships in sync at each sign-in. It can never grant `owner`.

The last step is `auth('session')->login($user)`: post-login actions (e-mail
2FA, TOTP, passkey) and the MFA policy still apply. The organization becomes
the current one, a login record is written (`id_type = sso_<uuid>`) and the
`sso-login` event fires.

## Enforcement

With `enforce`, password sign-in for addresses of the connection's domains is
refused with `AuthOrganizations.ssoRequired` (form login, JSON login and JWT
login all use `Session::check()`). E-mail sign-ins are refused before any
account lookup, so the answer depends only on the domain; username sign-ins
are refused only after the password matched. Magic links and codes are not
sent to such accounts (the generic response is kept). Passkeys already
registered keep working; remove them if your policy requires IdP-only access.

**`enforce` and MFA.** Enforcing SSO moves the primary authentication to the
IdP, including its MFA. The library's own second factor still runs after SSO
if you configured one (`Auth::$actions['login']`, `AuthSecurity::$mfaRequired`).
To rely on the IdP's MFA alone, exempt these users in your MFA policy
(`AuthSecurity::$mfaExemptGroups` or a custom `mfaPolicy` service) rather than
disabling MFA globally.

## Events and audit

| Event | Arguments |
|---|---|
| `sso-login` | `User`, `Organization`, `string $connectionUuid` |
| `sso-user-provisioned` | `User`, `Organization`, `string $connectionUuid` |

Audit entries: `sso.login`, `sso.user_linked`, `sso.user_provisioned`,
`sso.login_refused` (with a reason), `sso.connection_created|updated|deleted`.
They never contain assertions, tokens or settings.

## Maintenance

`php spark auth:sso purge` deletes expired replay records (schedule it next
to `auth:purge`). `auth:sso list <org>`, `auth:sso set <id> --enforce on`,
`auth:sso delete <id>` manage connections.

## Extension points

| Service | Class |
|---|---|
| `ssoManager` | `SsoManagerInterface` (`Services\SsoManager`) |
| `ssoConnectionRepository` | `SsoConnectionRepositoryInterface` |
| `ssoOidcClient` | `Libraries\Sso\OidcClient` (override `getJson()`/`postForm()` for proxies or pinning) |
| `ssoSamlProvider` | `Libraries\Sso\SamlServiceProvider` (override `settings()`) |
| `jwksProvider` | `JwksProviderInterface` (JWKS cache) |

Protected hooks of `SsoManager`: `resolveUser()`, `ensureMembership()`,
`provision()`, `signIn()`, `roleFor()`, `mappedRole()`, `callbackUrl()`,
`acsUrl()`, `metadataUrl()`.
