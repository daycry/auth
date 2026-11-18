# Consent and terms tracking

Record which version of your terms of service, privacy policy or marketing
opt-in each user accepted, require the current version of the mandatory ones,
and keep the history as legal proof (GDPR art. 7(1): the controller must be
able to demonstrate consent).

The feature is **off by default**: with no documents configured, no route is
registered, registration is unchanged and nothing is written.

## Configuration

```php
// app/Config/Auth.php (extends Daycry\Auth\Config\Auth)
public array $consentDocuments = [
    'terms' => [
        'version'  => '2026-01-01',   // bump it to require re-acceptance
        'required' => true,
        'url'      => '/terms',       // linked from the checkbox label
        'label'    => 'Terms of Service',
    ],
    'privacy'   => ['version' => '3', 'required' => true, 'url' => '/privacy'],
    'marketing' => ['version' => '1', 'required' => false, 'label' => 'Product news by e-mail'],
];
```

| Key | Meaning |
|---|---|
| array key | Document identifier (`[A-Za-z0-9_-]`, max 64 characters). Invalid entries are ignored. |
| `version` | Any non-empty string up to 64 characters. A user has accepted a document only when an active (not withdrawn) acceptance of **this exact version** exists. |
| `required` | Required documents must be accepted to register and, with the `consent` filter, to use the application. Defaults to `false`. |
| `url` | Optional link rendered next to the checkbox. |
| `label` | Optional human-readable name (defaults to the identifier). |

Run the migration (`php spark migrate --all`) to create the
`auth_user_consents` table (name configurable as `Auth::$tables['user_consents']`):

| Column | Content |
|---|---|
| `user_id` | Owner (foreign key to `users`, cascade on delete) |
| `document`, `version` | What was accepted |
| `accepted_at` | When |
| `withdrawn_at` | When it was withdrawn (`NULL` while active) |
| `ip_address`, `user_agent` | Request context of the acceptance (user agent truncated to 255 characters) |

Every acceptance is a new row; withdrawing sets `withdrawn_at` and never deletes
the row. Rows are indexed by `(user_id, document)`.

## Registration

With documents configured, the bundled registration form renders one checkbox
per document (`consent[<document>]`, partial `consent-fields` in
`Config\Auth::$views`). Registration — HTML or JSON — fails with a validation
error on `consent.<document>` for every required document that was not ticked:

```json
{"status": "error", "errors": {"consent.terms": "You must accept the Terms of Service to continue."}}
```

Accepted values are `1`, `true`, `on` and `yes`. JSON clients send an object:

```json
{"email": "...", "password": "...", "password_confirm": "...",
 "consent": {"terms": true, "privacy": true, "marketing": false}}
```

The user row and the consent rows are written in **one database transaction**:
either both exist or neither does. Ticked optional documents are recorded too;
unknown identifiers in the submission are ignored. `consent-accepted` events
and audit entries are emitted after the commit.

Custom registration views include the checkboxes with
`<?= view(setting('Auth.views')['consent-fields']) ?>`.

## Re-acceptance (`consent` filter)

Add the `consent` filter **after** an authentication filter on the routes that
need up-to-date consent:

```php
$routes->group('app', ['filter' => ['auth:session', 'consent']], static function ($routes) {
    // ...
});
```

A signed-in user who misses a required document, or accepted an older version,
is sent to `GET account/consent` (route `consent`) and comes back to the page
they asked for after accepting. JSON clients get `403`:

```json
{
  "status": "error",
  "code": "consent_required",
  "message": "Please review and accept the updated terms to continue.",
  "pending": ["terms"],
  "redirect": "https://example.com/account/consent"
}
```

The filter never blocks the consent page itself or `logout`, ignores anonymous
requests (leave those to `auth`) and lets an administrator who is
[impersonating](26-impersonation.md) the user through: an administrator can
never accept or withdraw on the user's behalf (`POST account/consent` is
refused while impersonating).

The `consent` route group (`GET`/`POST account/consent`, names `consent` and
`consent-action`, `auth:session` filter) is registered by `auth()->routes()`
only when documents are configured; the controller answers `404` otherwise.
Keep CSRF protection on the POST.

## Withdrawal

The consent page lists every document with its status. Unticking an
**optional** document withdraws it. Required documents cannot be withdrawn
there — unticking them has no effect — because using the service depends on
them: a user who no longer agrees closes the account through
[self-service deletion](05-controllers.md) (`account/security/delete`), which
keeps the consent rows as proof but strips their network data (see below).

## Programmatic API

`User` uses the `HasConsents` trait:

```php
$user->hasAcceptedCurrent('terms');      // bool — current version, not withdrawn
$user->pendingRequiredConsents();        // list<string> — required documents to (re)accept
$user->acceptConsent('marketing');       // records the current version (idempotent)
$user->acceptConsent('terms', $shownVersion); // throws if the configured version changed meanwhile
$user->withdrawConsent('marketing');     // bool — false when nothing was active
$user->consents();                       // list<UserConsent>, newest first
```

`acceptConsent()` throws `Daycry\Auth\Exceptions\InvalidArgumentException` for
an unknown document or a version that is not the configured one. The
programmatic API does not prevent withdrawing a required document — that rule
belongs to the page.

Events (`Events::on(...)`):

| Event | Arguments |
|---|---|
| `consent-accepted` | `User $user`, `string $document`, `string $version` |
| `consent-withdrawn` | `User $user`, `string $document` |

Audit entries `consent.accepted` / `consent.withdrawn` record the document (and
version) for the user.

Storage is behind `service('consentRepository')`
(`Daycry\Auth\Interfaces\ConsentRepositoryInterface`, default
`Models\ConsentRepository`). Replace the binding to store consents elsewhere.

## Data export and erasure

* The GDPR export (`UserDataExporter`, `account/security/export`,
  `auth:gdpr export`) contains a `consents` array with every row: document,
  version, accepted/withdrawn dates, IP address and user agent.
* Anonymisation (`UserAnonymizer`, self-service deletion, `auth:gdpr anonymize`)
  **keeps** the consent rows — they are the controller's proof — but sets
  `ip_address` and `user_agent` to `NULL`, in the same transaction as the rest
  of the erasure. Deleting the user row (hard delete) removes them through the
  foreign key.

See also [Audit and compliance](13-audit-and-compliance.md).
