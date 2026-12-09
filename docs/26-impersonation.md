# Administrator impersonation ("login as")

Support staff sometimes need to see the application exactly as a customer sees
it. Impersonation lets an authorised administrator temporarily become another
user **in the same browser session**, with a full audit trail, a hard time
limit, and without being able to act on the user's credentials or security
settings.

The feature is **disabled by default**. While disabled the stop route is not
registered, the admin start action answers `404` and
`Session::impersonate()` refuses.

## Configuration

```php
// app/Config/AuthSecurity.php (extends Daycry\Auth\Config\AuthSecurity)
public array $impersonation = [
    'enabled'                   => true,
    'permission'                => 'users.impersonate',
    'protectedGroups'           => ['superadmin'],
    'maxDuration'               => 3600,   // seconds
    'requireRecentConfirmation' => true,
];
```

| Key | Meaning |
|---|---|
| `enabled` | Master switch. |
| `permission` | RBAC permission the administrator needs (create it: `php spark auth:permission` or the admin panel). Wildcards such as `users.*` apply. |
| `protectedGroups` | Members of these groups can never be impersonated. |
| `maxDuration` | Impersonation ends automatically after this many seconds (minimum 60). |
| `requireRecentConfirmation` | Require a fresh step-up proof (`auth/confirm-password`, bound to the administrator, younger than `AuthSecurity::$passwordConfirmationLifetime`). Strongly recommended. |

## Starting and stopping

### Admin panel

Add the start route next to the other admin user routes (the admin group is
wired by the application, see `Controllers/Admin/BaseAdminController`):

```php
$routes->group('admin', ['filter' => ['auth:session', 'permission:users.impersonate']], static function ($routes): void {
    $routes->get('users/(:num)', 'Daycry\Auth\Controllers\Admin\UsersController::show/$1', ['as' => 'admin-user-show']);
    $routes->post('users/(:num)/impersonate', 'Daycry\Auth\Controllers\Admin\UsersController::impersonate/$1', ['as' => 'admin-user-impersonate']);
});
```

It is a `POST` (keep the CSRF filter on). On success the administrator is
redirected to `Auth::$redirects['login']` as the target user. Without a fresh
confirmation they are sent to `auth/confirm-password` and come back to the
user's admin page; any other refusal returns to `admin-user-show` with a
translated error. JSON clients get `403` with `code` set to the refusal reason
(table below).

`auth()->routes()` registers `POST auth/impersonate/stop` (route
`impersonate-stop`, `auth:session` filter) when the feature is enabled. It
restores the administrator and redirects to the impersonated user's admin page
(`admin-user-show`) or to the login redirect.

### Programmatically

```php
/** @var \Daycry\Auth\Authentication\Authenticators\Session $session */
$session = auth('session')->getAuthenticator();

$session->impersonate($target);      // throws ImpersonationException when refused
$session->isImpersonating();         // bool
$session->getImpersonator();         // ?User — the administrator
$session->stopImpersonating();       // no-op when not impersonating

auth()->isImpersonating();           // safe from any view or filter
```

## Refusals

`Daycry\Auth\Exceptions\ImpersonationException` (HTTP code 403) carries a
translated message and a stable `$reasonCode`:

| `reasonCode` | When |
|---|---|
| `disabled` | The feature is off. |
| `not_authenticated` | Nobody is signed in (or the session is pending a 2FA action). |
| `nested` | Already impersonating someone: stop first. |
| `not_interactive` | The administrator's session was restored from a remember-me cookie only. Sign in interactively. |
| `forbidden` | The administrator lacks the configured permission. |
| `confirmation_required` | No fresh step-up proof bound to the administrator. |
| `self` | The target is the administrator. |
| `target_banned` | The target is banned. |
| `target_protected` | The target is in a protected group, or holds the impersonation permission itself (no admin-to-admin pivoting). |

The target checks live in
`Daycry\Auth\Authentication\Services\ImpersonationPolicy`; override
`Session::createImpersonationPolicy()` to add rules (tenancy, support tickets…).

## What happens during an impersonation

* **Session.** Starting regenerates the session id (session fixation) and the
  CSRF hash, stores the administrator's id and the start time server-side, and
  removes every step-up and MFA proof from the session. The target's
  `last_active`, failed-login counter, device-session list and login history
  are untouched: this is not a login of the target, and no `login` event,
  suspicious-login check or remember-me token is produced. The administrator's
  device-session row follows the new session id, so revoking the
  administrator's session elsewhere also ends the impersonation.
* **Absolute timeout.** The administrator's `absoluteTimeout` keeps counting
  from their own sign-in; impersonation never extends it.
* **Every request** re-checks the administrator: if they were deleted, banned
  or lost the permission, the whole session is signed out (reason `revoked`).
  After `maxDuration` the administrator is restored automatically (reason
  `expired`).
* **Logout** while impersonating restores the administrator (reason `logout`)
  instead of ending the session; a second logout signs them out.
* **Stopping** regenerates the session id again and restores the
  administrator's sign-in time and own MFA proof. Their password confirmation
  is *not* restored: starting another impersonation needs a new step-up.

### Refused while impersonating

The administrator cannot use the target's credentials or change their security
posture. These endpoints answer with
`AuthCompliance.impersonationActionRefused` (redirect with an `error` flash, or
`403` + `code: impersonation_forbidden` for JSON):

* every `UserSecurityController` action except the read-only security overview
  and login activity: password and e-mail change, account deletion, TOTP
  setup/disable, recovery codes, data export, OAuth unlink, session
  revocation, and the step-up endpoints `auth/confirm-password` (+ `/options`)
  — so the administrator can never satisfy the target's factors or MFA policy;
* every WebAuthn endpoint (passkey registration, deletion, ceremonies);
* linking an OAuth provider (`oauth/link/*`) and the forced password reset;
* `POST account/consent`: an administrator never accepts or withdraws legal
  documents on the user's behalf (the `consent` filter lets impersonation
  sessions through).

Routes protected by `password-confirm` or `mfa-required` stay unreachable for
targets that need those proofs, by design. To refuse your own sensitive
actions, check `auth()->isImpersonating()`, or override
`refusedWhileImpersonating(string $method): bool` in a controller extending
`BaseAuthController`.

## Banner

Show a visible banner while impersonating. The bundled layout includes it; in
your own layouts:

```php
<?php helper('impersonation') ?>
<?= impersonation_banner() ?>   <!-- '' when not impersonating -->
```

The partial is the `impersonation_banner` key of `Config\Auth::$views`
(`\Daycry\Auth\Views\_impersonation_banner`) and receives `user`,
`impersonator`, `stopUrl` and `expiresAt`. It contains the CSRF-protected
"Return to my account" form.

## Audit and events

| Audit `event_type` | `user_id` | `actor_id` | `metadata` |
|---|---|---|---|
| `impersonation.started` | target | administrator | `{"max_duration": 3600}` |
| `impersonation.stopped` | target | administrator | `{"reason": "manual"}` (`manual`, `expired`, `logout`, `revoked`) |

Events:

| Event | Arguments |
|---|---|
| `impersonation-started` | `int\|string $impersonatorId`, `int\|string $targetId` |
| `impersonation-stopped` | `int\|string $impersonatorId`, `int\|string $targetId`, `string $reason` |

Use them to notify the user ("an administrator accessed your account") or a
security channel.

See also [MFA policy and step-up](18-mfa-policy.md) and
[Authorization](06-authorization.md).
