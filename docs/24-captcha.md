# CAPTCHA on public forms

The library can require a CAPTCHA on its public, unauthenticated forms —
login, registration, passwordless e-mail (magic link / code) and password-reset
requests — to slow down credential stuffing, sign-up spam and e-mail bombing.
It complements, and never replaces, the `rates` throttle and the per-account
lockout.

The feature is **disabled by default**; existing installations see no change.

Supported providers:

| `provider` | Service | Token field |
|---|---|---|
| `turnstile` | Cloudflare Turnstile | `cf-turnstile-response` |
| `hcaptcha` | hCaptcha | `h-captcha-response` |
| `recaptcha_v2` | Google reCAPTCHA v2 (checkbox / invisible) | `g-recaptcha-response` |
| `recaptcha_v3` | Google reCAPTCHA v3 (score) | `g-recaptcha-response` |

## Configuration

```php
// app/Config/AuthSecurity.php (extends Daycry\Auth\Config\AuthSecurity)
public array $captcha = [
    'enabled'          => true,
    'provider'         => 'turnstile',
    'siteKey'          => '0x4AAAAAAA...',
    'secretKey'        => '',          // set it in .env, see below
    'minScore'         => 0.5,         // reCAPTCHA v3 only
    'forms'            => ['login', 'register', 'magic-link', 'password-reset'],
    'timeout'          => 3.0,         // seconds, siteverify call
    'failOpen'         => false,       // provider outage => reject
    'expectedHostname' => 'example.com', // or a list, or null
    'verifyUrl'        => null,        // null = provider default
];
```

Keep the secret out of source control:

```ini
# .env
authSecurity.captcha.secretKey = "your-provider-secret"
```

| Key | Meaning |
|---|---|
| `enabled` | Master switch. While false no filter is attached and no widget is rendered. |
| `provider` | One of the providers above. An unknown provider or an empty `secretKey` makes every protected submission fail (fail closed) and logs an error. |
| `siteKey` | Public key rendered in the widget. |
| `secretKey` | Server-side secret sent only to the provider. Never rendered, logged or returned. |
| `minScore` | reCAPTCHA v3: the score must be numeric and `>=` this value. |
| `forms` | Which built-in forms are protected. |
| `timeout` | Connect and response timeout of the verification call (capped at 30 s). |
| `failOpen` | Only the literal `true` lets a submission through when the provider cannot be reached, answers a non-200 status or an unreadable body. An explicit rejection from the provider is never turned into a pass. |
| `expectedHostname` | When set, the `hostname` reported by the provider must match (case-insensitive). Recommended for Turnstile and hCaptcha keys shared across sites. |
| `verifyUrl` | Override the siteverify endpoint (corporate proxy, regional endpoint). |

## How it is enforced

`auth()->routes($routes)` attaches the `captcha:<form>` filter to the **POST**
route of every configured form:

| Form | Route |
|---|---|
| `login` | `POST login` |
| `register` | `POST register` |
| `magic-link` | `POST login/magic-link` (requesting a link or code; entering the code is not challenged) |
| `password-reset` | `POST password-reset` (requesting the e-mail; the token-protected reset form is not challenged) |

The filter runs after the `rates` throttle (so throttled clients never cost a
provider call) and is kept when a route group opts out of `routeFilters`.
`GET` requests are never checked.

Verification happens server-side against the provider's `siteverify` endpoint.
A submission is accepted only when:

1. a non-empty token of at most 8 KB was submitted;
2. the provider answered HTTP 200 with a JSON object whose `success` is
   strictly `true`;
3. for reCAPTCHA v3, `score >= minScore` and `action` equals the form's action
   (`login`, `register`, `magic_link`, `password_reset`), so a token minted for
   one form cannot be replayed on another;
4. when `expectedHostname` is configured, `hostname` matches.

The client IP (`remoteip`, resolved through the application's trusted-proxy
settings) is forwarded to the provider; hCaptcha also receives the site key.
Providers make each token single-use, so a replayed token is rejected by the
provider itself.

### Failure responses

* **HTML forms** are redirected back to the form with a translated `error`
  flash message and the old input — with every password field, the CAPTCHA
  token and the CSRF field removed.
* **JSON clients** (`Content-Type: application/json`, `Accept:
  application/json` or AJAX) receive `422`:

```json
{
  "status": "error",
  "code": "captcha_invalid",
  "message": "The security check failed. Please try again.",
  "token": {"name": "csrf_test_name", "hash": "..."}
}
```

| `code` | When |
|---|---|
| `captcha_required` | No token was submitted (the provider is not called). |
| `captcha_invalid` | The provider rejected the token, the v3 score/action or the hostname did not match, or the configuration is incomplete. |
| `captcha_unavailable` | The provider could not be reached and `failOpen` is false. |

Every failure fires `Events::trigger('captcha-failed', string $form, string $reason)`
where `$reason` is one of the `CaptchaVerifierInterface` constants. The token
is never part of the event, the response or the logs.

## JSON and native clients

Send the token in the provider's field, in a generic `captcha_token` body field
(form or JSON), or in the `X-Captcha-Token` header:

```http
POST /login
Content-Type: application/json
X-Captcha-Token: <token from the widget / mobile SDK>

{"email": "user@example.com", "password": "..."}
```

## Views

The bundled `login`, `register`, `magic-link-login` and `password-reset-request`
views include the widget automatically when the CAPTCHA is enabled for that
form. Custom views use the helper:

```php
<?php helper('captcha') ?>
<form method="post" action="<?= url_to('login') ?>">
    <?= csrf_field() ?>
    ...
    <?= captcha_widget('login') ?>   <!-- '' when not required -->
    <button type="submit">Sign in</button>
</form>
```

`captcha_enabled(string $form): bool` tells whether the form is protected.
The partial is the `captcha` key of `Config\Auth::$views`
(`\Daycry\Auth\Views\_captcha`); override it to restyle the widget. It receives
`form`, `provider`, `siteKey`, `field`, `action`, `script` and `widgetClass` —
never the secret.

For reCAPTCHA v3 the partial adds a hidden `g-recaptcha-response` field and
requests a token with the form's action on submit, preserving the clicked
submit button (the magic-link form has two). Remember to allow the provider's
script and frame origins in your Content-Security-Policy.

## Protecting your own forms

Apply the filter with any form name. Application-defined names are enforced
whenever the CAPTCHA is enabled (the `forms` list only selects built-in forms):

```php
$routes->post('contact', 'Contact::send', ['filter' => 'captcha:contact']);
```

```php
<?= captcha_widget('contact') ?>
```

## Replacing the verifier

`service('captchaVerifier')` returns a `Daycry\Auth\Interfaces\CaptchaVerifierInterface`
(`HttpCaptchaVerifier` by default). Bind your own implementation to support
another provider or add metrics:

```php
// app/Config/Services.php
public static function captchaVerifier(bool $getShared = true): CaptchaVerifierInterface
{
    return $getShared ? static::getSharedInstance('captchaVerifier') : new MyVerifier();
}
```

`verify(string $token, ?string $remoteIp, string $form): Result` must return a
`Daycry\Auth\Result`; on failure `reason()` should be one of the interface
constants (`captcha_missing`, `captcha_invalid`, `captcha_score`,
`captcha_action`, `captcha_hostname`, `captcha_unavailable`,
`captcha_misconfigured`). `HttpCaptchaVerifier` exposes protected
`evaluate()`, `siteverify()` and `client()` hooks.

## Testing your application

Inject a fake verifier so tests never call the provider:

```php
Services::injectMock('captchaVerifier', new class () implements CaptchaVerifierInterface {
    public function verify(string $token, ?string $remoteIp, string $form): Result
    {
        return new Result(['success' => $token === 'pass']);
    }
});
```

See also [Security hardening](17-security-hardening.md) and
[Filters](04-filters.md).
