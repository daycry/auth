# LDAP / Active Directory sign-in

LDAP turns a directory (Active Directory, OpenLDAP, FreeIPA, …) into a password
source for the regular session login. It is **disabled by default** and needs
the PHP `ldap` extension (`ext-ldap`, listed under `suggest` in
`composer.json`).

The login form does not change: when it submits `email` or `username` plus
`password`, `Session::check()` / `attempt()` asks the directory instead of the
local password hash for directory accounts. Everything after the password
check is unchanged: per-user lockout, bans, post-login actions (2FA), device
sessions, remember-me and the `login` / `failedLogin` events.

## Configuration

Create `app/Config/AuthLdap.php` extending `Daycry\Auth\Config\AuthLdap`:

```php
<?php

namespace Config;

use Daycry\Auth\Config\AuthLdap as BaseAuthLdap;

class AuthLdap extends BaseAuthLdap
{
    public bool $enabled = true;

    public array $hosts      = ['dc1.example.com', 'dc2.example.com']; // tried in order
    public int $port         = 636;
    public string $encryption = 'ldaps';   // or 'starttls' (port 389)
    public ?string $caCertFile = '/etc/ssl/certs/corp-ca.pem';
    public int $timeout      = 5;

    public string $baseDn       = 'OU=People,DC=example,DC=com';
    public string $bindDn       = 'CN=svc-auth,OU=Service,DC=example,DC=com';
    public string $bindPassword = '';       // set from .env: authldap.bindPassword

    public string $userFilter = '(&(objectClass=person)(|(mail={login})(sAMAccountName={login})))';

    public array $attributes = [
        'email'       => 'mail',
        'username'    => 'sAMAccountName',
        'displayName' => 'displayName',
        'guid'        => 'objectGUID',   // OpenLDAP: 'entryUUID'
    ];

    public string $groupAttribute = 'memberOf';
    public array $groupMap = [
        'CN=App Admins,OU=Groups,DC=example,DC=com'  => 'admin',
        'CN=App Editors,OU=Groups,DC=example,DC=com' => 'editor',
    ];

    public bool $jitProvisioning = true;
    public bool $fallbackToLocal = true;
}
```

| Property | Default | Meaning |
|---|---|---|
| `$enabled` | `false` | Master switch |
| `$hosts`, `$port` | `[]`, `636` | Servers (no scheme) and port |
| `$encryption` | `'ldaps'` | `ldaps` or `starttls`; anything else is plaintext and **refused** unless `$allowInsecure` |
| `$allowInsecure` | `false` | Permit plaintext — local test directories only |
| `$caCertFile`, `$verifyCertificate` | `null`, `true` | CA bundle; certificate verification (`TLS_REQCERT demand`) |
| `$timeout` | `5` | Network/operation timeout (s) |
| `$baseDn` | `''` | Search base |
| `$bindDn`, `$bindPassword` | `''` | Service account for the search; empty DN = anonymous search; a DN with an empty password is refused |
| `$userFilter` | see above | `{login}` is replaced by the escaped login |
| `$credentialFields` | `['email', 'username']` | Login fields looked up in the directory |
| `$attributes` | see above | Local field → directory attribute |
| `$groupAttribute`, `$groupMap` | `'memberOf'`, `[]` | Group DN → local RBAC group |
| `$jitProvisioning` | `false` | Create the local account on the first directory login |
| `$fallbackToLocal` | `true` | Unlinked local accounts keep their local password |

## How a login works

1. The identifier is resolved locally first. The directory is used when there
   is no local account, when the local account is linked to the directory, or
   when `$fallbackToLocal` is `false`. Otherwise the local password is checked
   as usual, so existing local accounts keep working.
2. The service account binds and searches `$baseDn` with `$userFilter`. The
   login is escaped with `ldap_escape(..., LDAP_ESCAPE_FILTER)` (RFC 4515), so
   `*`, `(`, `)`, `\` and NUL cannot change the filter. The search must return
   **exactly one** entry.
3. The found DN is bound with the submitted password. An empty password is
   never sent (many servers treat it as an anonymous bind that "succeeds").
4. The local account linked to the entry (identity type `ldap`, `secret` =
   `guid:<objectGUID hex>` or `dn:<dn>`, `name` = current DN) is used. If none
   is linked:
    - with `$fallbackToLocal = false`, a local account with the same e-mail is
      linked;
    - otherwise, with `$jitProvisioning`, a new account is created (username
      from the mapped attribute, made unique; a password-less e-mail identity;
      default group) — never when the e-mail already belongs to an unlinked
      local account;
    - otherwise the login fails.
5. Mapped groups are synchronised on **every** directory login: mapped groups
   the entry has are added, mapped groups it lost are removed, unmapped local
   groups are never touched. Unknown local group names are skipped and logged.
6. `Session` finishes the login: bans, lockout, 2FA actions, device sessions
   and events apply as for any password login.

Directory errors (unreachable server, TLS failure, bad service account) fail
closed: the login fails with the generic message and the error is logged
without credentials. Wrong directory passwords of linked accounts count towards
the per-user lockout.

Events: `ldap-login` (`$user`, `$dn`) and `ldap-user-provisioned` (`$user`).
Audit: `ldap.provisioned`, `ldap.groups_synced`.

## Directory-managed passwords

A linked account's password lives in the directory. Password reset, forced
reset and the self-service change/set password form refuse it with
`AuthFactors.ldapPasswordManaged`; the reset request still answers with the
usual neutral message (no account enumeration) but sends no e-mail. Other
passwordless sign-in methods you enable (magic link, passkeys, OAuth) are not
checked against the directory: disable them, or ban accounts, when directory
deactivation must be immediate.

## Diagnostics

```bash
php spark auth:ldap test ada@example.com
```

Connects with the configured transport, binds the service account, runs the
search and prints the number of entries, the DN, the mapped attributes and the
local groups the entry maps to. It never asks for or prints a password and does
not bind as the user.

## Extending

- `service('ldapConnection')` — `Daycry\Auth\Interfaces\LdapConnectionInterface`
  (default `Libraries\Ldap\ExtLdapConnection`). Replace it to add connection
  pooling or a different client.
- `service('ldapAuthenticator')` — `Daycry\Auth\Interfaces\LdapAuthenticatorInterface`
  (default `Services\LdapAuthenticator`, protected hooks for provisioning,
  group sync and attribute mapping).
- `Session::checkLdapCredentials()` is the protected hook where the session
  authenticator consults the directory.
