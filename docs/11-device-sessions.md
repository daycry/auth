# 📱 Device Sessions

Device Sessions let you track every device and browser from which a user has logged in. Users can see their active sessions and sign out from any device remotely — the same "Manage active sessions" feature you see in apps like GitHub, Google, or Slack.

## 📋 Table of Contents

- [How It Works](#how-it-works)
- [Configuration](#configuration)
- [Database Migration](#database-migration)
- [Revocation Invalidates the Live Session](#revocation-invalidates-the-live-session)
- [Viewing Active Sessions](#viewing-active-sessions)
- [Terminating Sessions](#terminating-sessions)
- [Concurrent Session Limit](#concurrent-session-limit)
- [Trusted Devices (2FA bypass)](#trusted-devices-2fa-bypass)
- [Login Activity Feed](#login-activity-feed)
- [UserSecurityController Integration](#usersecuritycontroller-integration)
- [Building a Sessions Management Page](#building-a-sessions-management-page)
- [Admin CLI](#admin-cli)
- [Testing Device Sessions](#testing-device-sessions)

---

## How It Works

When a user logs in, a record is created in the `auth_device_sessions` table containing:

| Field | Description |
|-------|-------------|
| `user_id` | The user who logged in |
| `uuid` | A unique identifier for this session (UUID v7) |
| `ip_address` | The IP address at login time |
| `user_agent` | The browser/device string |
| `last_active` | Timestamp of the most recent activity |
| `logged_out_at` | When the session was terminated (null = still active) |
| `trusted_until` | Datetime until which this device skips 2FA (null = not trusted) |
| `created_at` | When the session was created |

When the user logs out, the session record is updated with a `logged_out_at` timestamp.

A terminated row (`logged_out_at` set) is no longer cosmetic: with `trackDeviceSessions` enabled, every authenticated request re-checks that the live PHP session still maps to a non-terminated row, so revoking a session genuinely signs that device out. See [Revocation Invalidates the Live Session](#revocation-invalidates-the-live-session).

---

## Configuration

Enable device session tracking in `app/Config/Auth.php`:

```php
public array $sessionConfig = [
    'field'                => 'user',
    'allowRemembering'     => true,
    'rememberCookieName'   => 'remember',
    'rememberLength'       => 30 * DAY,

    // Enable device session tracking
    'trackDeviceSessions'  => true,
];
```

With `trackDeviceSessions` set to `true`, every successful login call to `Session::startLogin()` automatically creates a device session record.

---

## Database Migration

Device sessions require the `auth_device_sessions` table, which is created by the migration at:

```text
src/Database/Migrations/2026-02-26-000002_create_device_sessions_table.php
```

Run it (and all later migrations) with:

```bash
php spark migrate --all
```

The table also includes a `uuid` column for safe external exposure (never expose the integer `id` directly in APIs or URLs).

Performance indexes that back the active-session queries, concurrent-session enforcement, and the purge command are added by a later migration, `2026-06-05-000001_add_session_and_login_indexes` — a composite `(user_id, logged_out_at)` and a single-column `(logged_out_at)` on `auth_device_sessions`.

---

## Revocation Invalidates the Live Session

When `sessionConfig['trackDeviceSessions']` is `true`, revoking a device session now **actually logs that device out** on its next request — it no longer merely flips a database column while the cookie keeps working.

### What changed

Previously, terminating a session only set `logged_out_at` on the `auth_device_sessions` row. The PHP session cookie itself stayed valid, so a "revoked" device could keep making authenticated requests until the cookie naturally expired.

Now, on **every authenticated request**, the `Session` authenticator verifies that the current PHP session still maps to a non-terminated `auth_device_sessions` row. A session that was revoked remotely — or evicted by the [concurrent-session limit](#concurrent-session-limit) — is forced to re-authenticate.

### Where the check happens

The check runs inside `Session::checkUserState()`, which backs every `auth()->loggedIn()` / `auth()->user()` call (and therefore the `auth` / `chain` filters). When tracking is enabled and the live session has been terminated, the authenticator drops the user to the anonymous state and clears the session user info:

```php
// Daycry\Auth\Authentication\Authenticators\Session::checkUserState()
if (
    (setting('Auth.sessionConfig')['trackDeviceSessions'] ?? false)
    && ! $this->deviceRecorder->isCurrentSessionActive()
) {
    $this->userState = AuthenticationState::ANONYMOUS;
    $this->sessionState->forgetUser();

    return;
}
```

`DeviceSessionRecorder::isCurrentSessionActive()` first looks up the row by the **uuid** stored in the PHP session at login (`auth_device_session`, `DeviceSessionRecorder::SESSION_KEY`); sessions that predate this binding fall back to the current `session_id()` via `DeviceSessionModel::isSessionActive(string $sessionId): bool`.

The uuid binding matters because CodeIgniter regenerates the PHP session id periodically (`Config\Session::$timeToUpdate`, 5 minutes by default): matching on the session id alone stopped detecting a revocation after the first regeneration. A bound session whose row no longer exists (terminated, then purged) is treated as terminated.

### Fail-safe behaviour (no false logouts)

`isSessionActive()` returns `false` **only when a row exists and has been terminated** (`logged_out_at` is set). It returns `true` in every other case:

| Situation | `isSessionActive()` | Effect on the request |
|-----------|---------------------|-----------------------|
| Matching row exists, `logged_out_at IS NULL` | `true` | Stays logged in |
| Matching row exists, `logged_out_at` set (revoked / evicted) | `false` | Forced to re-authenticate |
| **No matching row** (predates tracking, or recording silently failed) | `true` | Stays logged in |
| Session bound by uuid, row deleted | `false` | Forced to re-authenticate |
| No active PHP session id (e.g. CLI / tests) | `true` | Stays logged in |
| Lookup throws (DB error) | `true` (logged) | Stays logged in |

This is deliberately fail-safe: a session that has no tracked row is **never** falsely logged out. Sessions created before device tracking was enabled — and sessions whose row recording silently failed (device tracking is non-critical and swallows its own errors) — continue to work normally. Only an explicitly terminated row triggers re-authentication.

> Because the verdict is recomputed per request, no in-memory cache hides a fresh revocation: the device is cut off on its very next request.

---

## Viewing Active Sessions

The `HasDeviceSessions` trait is mixed into the `User` entity and provides all session management methods.

### Get All Sessions for a User

```php
$user     = auth()->user();
$sessions = $user->getDeviceSessions();

foreach ($sessions as $session) {
    echo $session->ip_address;      // "203.0.113.42"
    echo $session->user_agent;      // "Mozilla/5.0 (Macintosh; ...)"
    echo $session->created_at;      // "2026-02-28 10:30:00"
    echo $session->last_active;     // "2026-02-28 12:15:00"
    echo $session->uuid;            // "0195d8b2-..." (safe to expose)
}
```

### Get Only Active (Not Logged-Out) Sessions

```php
$activeSessions = $user->getActiveDeviceSessions();
```

### Identify the Current Session

Each device session is linked to the current PHP session ID. You can highlight the "current device" in the UI:

```php
$currentSessionId = session()->get('device_session_id');

foreach ($user->getActiveDeviceSessions() as $session) {
    $isCurrent = ($session->id === $currentSessionId);
}
```

---

## Terminating Sessions

### Terminate a Specific Session

```php
// Using the session's UUID (safe for URLs/forms)
$user->terminateDeviceSessionByUuid($uuid);

// Using the internal integer ID (internal use only)
$user->terminateDeviceSession($id);
```

### Terminate All Other Sessions (Keep Current)

Useful for "Sign out everywhere else" functionality:

```php
$currentSessionId = session()->get('device_session_id');
$user->terminateOtherDeviceSessions($currentSessionId);
```

### Terminate All Sessions (Including Current)

```php
$user->terminateAllDeviceSessions();
// Then redirect to login
```

---

## Concurrent Session Limit

Cap how many simultaneous active sessions a single user can hold. When a new login pushes the count above the limit, the oldest sessions are terminated automatically.

### Enable

```php
// app/Config/Auth.php

// 0 = unlimited (default).
// 5 = at most 5 concurrent sessions; oldest are terminated on each new login.
public int $maxConcurrentSessions = 5;
```

Requires `sessionConfig.trackDeviceSessions = true`.

### Behaviour

`DeviceSessionRecorder::recordSession()` calls `DeviceSessionModel::enforceConcurrentSessionLimit()` *before* creating the new row:

1. Counts active sessions for the user (`logged_out_at IS NULL`).
2. If the count + 1 (the new session about to be created) would exceed the limit, the oldest active rows are terminated via `terminateSession()` — by `last_active` ascending — until exactly `limit - 1` remain.
3. The new session is then inserted normally.

### Use cases

| Scenario | Suggested limit |
|----------|-----------------|
| SaaS with per-seat licensing | 1 (single device) |
| Consumer app | 5–10 |
| API portal / dev tools | 0 (unlimited) |

### Edge cases

- The session a user is currently using **can** be among the terminated ones — they will be redirected to login on their next request from that device.
- The PHP session cookie itself stays in the browser until the next request, but it is now inert: on that next request the authenticator's [live revocation check](#revocation-invalidates-the-live-session) sees `logged_out_at` is set and drops the user to anonymous, so an evicted device is genuinely signed out (this requires `trackDeviceSessions = true`).
- Forcing the user to log out from the **current** device is intentional when the limit is set to 1: it implements "single device" licensing.

---

## Trusted Devices (2FA bypass)

The `trusted_until` column on `auth_device_sessions` powers the "Trust this device" feature in 2FA. After successful TOTP verification, the user can opt to skip 2FA on the same device for a configurable period.

See [TOTP — Trust This Device](10-totp-2fa.md#trust-this-device) for the full user flow, security properties, and revocation paths.

### Helper methods on the model

```php
/** @var \Daycry\Auth\Models\DeviceSessionModel $model */
$model = model(\Daycry\Auth\Models\DeviceSessionModel::class);

// Trust the session identified by $uuid for $lifetime seconds.
$model->markTrusted($uuid, 30 * DAY);

// Returns the DeviceSession if trusted_until > now, else null.
$session = $model->findTrustedByUuid($uuid);

// Clears the trust flag.
$model->revokeTrust($uuid);
```

---

## Login Activity Feed

A user-facing endpoint that shows the user's recent login attempts (success + failure) — distinct from device sessions, this lists every entry from `auth_logins` so the user can spot suspicious activity targeting their account.

```php
// Wire the route once
$routes->group('account/security', ['filter' => 'auth:session', 'namespace' => 'Daycry\Auth\Controllers'], static function ($routes) {
    $routes->get('activity', 'UserSecurityController::loginActivity', ['as' => 'security-activity']);
});
```

The default view (`Views/security/login_activity.php`) is a Bootstrap 5 table showing timestamp, success/failure, identity type, IP, and User-Agent. Override the view via `setting('Auth.views')['security_login_activity']`.

The `?limit=NN` query parameter (default 25, capped at 100) controls how many recent entries are shown.

---

## UserSecurityController Integration

Daycry Auth includes a `UserSecurityController` with ready-made actions for session management. Register the routes:

```php
// app/Config/Routes.php
$c = '\Daycry\Auth\Controllers\UserSecurityController::';

$routes->group('account/security', ['filter' => 'auth:session'], static function ($routes) use ($c) {
    // Overview: lists the active device sessions
    $routes->get('/',                   $c . 'index',             ['as' => 'security']);
    // POST field `session_id` — the session must belong to the current user
    $routes->post('sessions/revoke',     $c . 'revokeSession',     ['as' => 'security-revoke-session']);
    // Revokes every session except the current one
    $routes->post('sessions/revoke-all', $c . 'revokeAllSessions', ['as' => 'security-revoke-all']);
});
```

See [Controllers — UserSecurityController](05-controllers.md#usersecuritycontroller) for the full route group (password, e-mail, OAuth, account deletion).

---

## Building a Sessions Management Page

Here is a complete, working example of a device sessions page.

### Controller

```php
<?php

namespace App\Controllers;

use App\Controllers\BaseController;

class SecurityController extends BaseController
{
    public function sessionsView()
    {
        $user             = auth()->user();
        $sessions         = $user->getActiveDeviceSessions();
        $currentSessionId = session()->get('device_session_id');

        return view('security/sessions', [
            'sessions'         => $sessions,
            'currentSessionId' => $currentSessionId,
        ]);
    }

    public function terminateSession(string $uuid)
    {
        $user = auth()->user();
        $user->terminateDeviceSessionByUuid($uuid);

        return redirect()->back()->with('message', 'Session terminated successfully.');
    }

    public function terminateOtherSessions()
    {
        $user             = auth()->user();
        $currentSessionId = session()->get('device_session_id');

        $user->terminateOtherDeviceSessions($currentSessionId);

        return redirect()->back()->with('message', 'All other sessions have been terminated.');
    }
}
```

### View

```html
<!-- app/Views/security/sessions.php -->
<div class="container mt-4">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <h2>Active Sessions</h2>
        <?= form_open('security/sessions/other/all', ['method' => 'delete']) ?>
            <button type="submit" class="btn btn-warning btn-sm"
                    onclick="return confirm('Sign out all other sessions?')">
                Sign Out Everywhere Else
            </button>
        <?= form_close() ?>
    </div>

    <?php if (session('message')): ?>
        <div class="alert alert-success"><?= session('message') ?></div>
    <?php endif ?>

    <div class="list-group">
        <?php foreach ($sessions as $session): ?>
            <div class="list-group-item d-flex justify-content-between align-items-center">
                <div>
                    <!-- Parse user agent for a friendly name -->
                    <strong>
                        <?php
                            // Simple device type detection
                            $ua = $session->user_agent ?? '';
                            if (str_contains($ua, 'Mobile')) echo '📱 Mobile';
                            elseif (str_contains($ua, 'Tablet')) echo '📟 Tablet';
                            else echo '💻 Desktop';
                        ?>
                    </strong>

                    <?php if ($session->id === $currentSessionId): ?>
                        <span class="badge bg-success ms-2">Current Session</span>
                    <?php endif ?>

                    <div class="text-muted small mt-1">
                        IP: <?= esc($session->ip_address) ?>
                        &nbsp;·&nbsp;
                        Last active: <?= esc($session->last_active) ?>
                        &nbsp;·&nbsp;
                        Signed in: <?= esc($session->created_at) ?>
                    </div>
                </div>

                <?php if ($session->id !== $currentSessionId): ?>
                    <?= form_open('security/sessions/' . esc($session->uuid), ['method' => 'delete']) ?>
                        <button type="submit" class="btn btn-outline-danger btn-sm">
                            Sign Out
                        </button>
                    <?= form_close() ?>
                <?php endif ?>
            </div>
        <?php endforeach ?>
    </div>
</div>
```

---

## New Device Login Notification

You can notify users when a login occurs from an unrecognized device by listening to the `login` event:

```php
<?php

// app/Config/Events.php
use CodeIgniter\Events\Events;

Events::on('login', static function ($user) {
    // Compare current IP/UA against known sessions
    $knownIps = array_column($user->getActiveDeviceSessions(), 'ip_address');
    $currentIp = service('request')->getIPAddress();

    if (! in_array($currentIp, $knownIps, true)) {
        // Send a notification email
        $email = service('email');
        $email->setTo($user->email)
              ->setSubject('New sign-in to your account')
              ->setMessage(
                  "A new sign-in to your account was detected from IP: {$currentIp}.\n" .
                  "If this wasn't you, please change your password immediately."
              )
              ->send();
    }
});
```

---

## Admin CLI

Administrators can terminate every active session for a user from the CLI — useful for support cases ("they think someone has access to their account, kick everyone off"):

```bash
php spark auth:sessions terminate -e alice@example.com
php spark auth:sessions terminate -i 42
```

This sets `logged_out_at` on every active row in `auth_device_sessions` for the user. With `trackDeviceSessions = true`, their next request from any browser/device hits the [live revocation check](#revocation-invalidates-the-live-session), is dropped to anonymous, and falls back to login.

> The PHP session ID lives in the cookie until the user's next request. On that request the authenticator sees the matching row is terminated (`logged_out_at` set) and forces re-authentication.

See [CLI Commands — auth:sessions](14-cli-commands.md#authsessions) for the full reference.

---

## Testing Device Sessions

```php
<?php

namespace Tests\Authentication;

use Tests\Support\DatabaseTestCase;

class DeviceSessionTest extends DatabaseTestCase
{
    public function testLoginCreatesDeviceSession(): void
    {
        // Ensure tracking is enabled
        $this->injectMockAttributes(['sessionConfig' => ['trackDeviceSessions' => true]]);

        $user = $this->createUser('user@example.com', 'secret');

        auth('session')->attempt(['email' => 'user@example.com', 'password' => 'secret']);

        $sessions = $user->getActiveDeviceSessions();
        $this->assertCount(1, $sessions);
    }

    public function testTerminateSessionRemovesRecord(): void
    {
        $this->injectMockAttributes(['sessionConfig' => ['trackDeviceSessions' => true]]);

        $user = $this->createUser('user@example.com', 'secret');
        auth('session')->attempt(['email' => 'user@example.com', 'password' => 'secret']);

        $sessions = $user->getActiveDeviceSessions();
        $this->assertCount(1, $sessions);

        $user->terminateDeviceSessionByUuid($sessions[0]->uuid);

        $this->assertCount(0, $user->getActiveDeviceSessions());
    }
}
```

---

## Security Tips

!!! tip "Best Practices"

    - Always use the `uuid` column when referencing sessions in URLs or API responses — never expose the integer `id`.
    - Show the user a "when and from where" summary so they can spot unfamiliar sessions.
    - Consider sending an email notification on new device logins for high-security applications.
    - Pair device sessions with per-user account lockout for defense in depth.

---

🔗 **See also**:
- [TOTP Two-Factor Authentication](10-totp-2fa.md) — Additional login security
- [Password Reset](03-authentication.md#password-reset) — Let users recover access
- [Configuration](02-configuration.md) — Full `sessionConfig` options
