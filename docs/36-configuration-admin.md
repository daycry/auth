# Authentication configuration console

The optional console shows the package configuration catalog and the source of editable values. Interactive operators can draft, review, publish and restore revisions. It also provides audited administration of OpenID Connect clients, SCIM tokens and selected SSO connection settings.

## Enable the console

1. Apply the package migrations. Use a separate database or configuration table names for each installation that shares a database.
2. Extend `Daycry\Auth\Config\AuthAdmin` in `app/Config/AuthAdmin.php`. Enable the module and list the UUIDs of the operators admitted to the console. Assign capabilities explicitly.
3. Register the read-only Settings handler first in the application's existing `app/Config/Settings.php` handler list. Keep the existing writable handlers after it.
4. In `app/Config/Routes.php`, call `auth()->configurationRoutes($routes)` alongside the normal authentication routes.
5. Sign in with an admitted account. Use the existing confirmation screen to verify a passkey or TOTP, then visit `/admin/auth/config` over HTTPS.

```php
namespace Config;

use Daycry\Auth\Config\AuthAdmin as BaseAuthAdmin;

class AuthAdmin extends BaseAuthAdmin
{
    public bool $enabled = true;

    public array $operators = [
        'replace-with-author-uuid' => ['view', 'edit', 'publish', 'oidc.view'],
        'replace-with-reviewer-uuid' => ['view', 'approve'],
        'replace-with-delegate-uuid' => ['organization.view'],
    ];

    public array $organizationScopes = [
        'replace-with-delegate-uuid' => ['replace-with-organization-uuid'],
    ];
}
```

```php
// Inside the application's Settings configuration class.
public $handlers = ['authConfiguration', 'database'];

public $authConfiguration = [
    'class' => \Daycry\Auth\Services\Configuration\ConfigurationSettingsHandler::class,
    'writeable' => false,
];
```

Replace the example UUIDs with real principals and organization IDs. Deployment configuration owns access and the proof lifetime. The existing user administration controller protects admitted operators from account mutations. Apply the same protection in any application-specific administration or identity recovery paths. The console uses explicit routes, CSRF protection on mutations, fresh session-bound factor proof, rate limits and no-store responses.

## Publish and restore

The console shows an editable form for reviewed runtime keys. Deployment-managed settings and unsupported secret fields remain in the catalog with their management status. Entries in `AuthAdmin::$lockedSettings` take their value from deployment configuration. Removing a revision override restores the application's Settings value.

Prepare a draft, check the differences and confirm publication. An operator with `approve` must review and approve a critical draft before its author publishes it. Approval expires after 15 minutes by default. Create a new draft if approval expires. A used confirmation cannot be replayed. A draft based on a superseded revision cannot overwrite it. A published revision can be selected as the basis for a restoration draft.

If web access is unavailable, an authorized deployment operator can use the console command:

```sh
php spark auth:configuration active
php spark auth:configuration restore <published-revision-id>
php spark auth:configuration restore defaults
```

Recovery creates an audited revision. Active changes are read from a complete snapshot on subsequent requests. Restart or reconfigure long-lived application workers when deploying the handler itself.

## Reference an LDAP bind secret

Provision the secret in deployment infrastructure and add an operator-visible alias. The default provider resolves an environment variable. An installation can supply its own `ConfigurationSecretProviderInterface` implementation through `AuthAdmin::$secretProvider`.

```php
// Inside AuthAdmin. Store reference names here.
public array $secretReferences = [
    'AuthLdap.bindPassword' => [
        'next-bind' => 'LDAP_NEXT_BIND_PASSWORD',
    ],
];
```

Create a new alias for each version and keep the previous reference available throughout the recovery window. Select the new alias in the panel and use the critical change approval flow. Revisions store the alias, and publication validates that the provider can resolve it. The LDAP bind resolves the secret when it is needed. The review and resource pages redact protected values. If an active reference becomes unavailable, LDAP refuses the bind. Restore a revision with a provisioned reference or restore the deployment defaults.

## Manage integrations

| Resource | Required capabilities | Operations |
|---|---|---|
| OpenID Connect clients | `oidc.view` and `oidc.manage` | Register a client with redirect URIs, scopes and an authentication method. Rename, rotate the client secret or revoke a client. |
| SCIM tokens | `organization.view` and `scim.manage` | Issue, rotate or revoke tokens for an organization in the operator's scope. New tokens expire after 1 to 365 days. |
| SSO connections | `organization.view` and `sso.manage` | Rename, enable or disable an existing connection for an organization in the operator's scope. |

Every change requires a draft and a second operator with `integration.approve` and the relevant viewing capability. An organization reviewer also needs the same organization in their deployment scope. The author then applies the approved request before it expires. The requests list records the author, reviewer, resource, action and completion. Applying a completed request again cannot repeat the operation.

Use `/admin/auth/config/integrations/oidc` for client administration and `/admin/auth/config/integrations/organizations/<organization-uuid>` for organization integrations. Client secrets and SCIM tokens are rendered only in the successful response. Rotation invalidates the previous credential immediately. If the response is lost, prepare a new rotation request.

Apply the integration request migration before enabling these routes. The bundled resource repositories and the console must use the same database connection so the resource write and the completion record commit together. With custom repositories or a separate configuration database, use the existing management interfaces and console commands for writes. Set `AuthAdmin::$integrationRequestsTable` alongside the other configuration table names before migrating if the database is shared by multiple installations.

Use the existing operator commands to provision SAML or OIDC identity providers, manage their private keys and credentials, or change trust settings on an existing OIDC client. [OIDC client administration](35-oidc-provider.md) · [SCIM token administration](34-scim.md) · [SSO connections](33-enterprise-sso.md)
