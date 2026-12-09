# SMS two-factor authentication

!!! warning "A restricted authenticator"
    NIST SP 800-63B classifies SMS one-time codes as a **restricted**
    authenticator: SIM swapping, number porting, SS7 interception and malware
    can redirect texts. Offer SMS as a fallback for users who cannot use an
    authenticator app ([TOTP](10-totp-2fa.md)) or a [passkey](15-webauthn.md),
    tell them about the risk (the bundled enrolment page does), and keep a
    stronger factor available. Do not use SMS where phishing-resistant MFA is
    required.

SMS 2FA is **disabled by default**. While `AuthSecurity::$smsTwoFactorEnabled`
is `false` the phone routes are not registered (and the controller 404s), the
`Sms2FA` action never challenges, and phones do not count as a second factor.

## Enable

```php
// app/Config/AuthSecurity.php
public bool $smsTwoFactorEnabled = true;
public int $smsCodeLifetime      = 300; // seconds a code stays valid
public int $smsCodeMaxAttempts   = 5;   // wrong guesses before the code dies
public int $smsResendThrottle    = 60;  // seconds between two codes
public int $smsMaxSendsPerHour   = 5;   // codes per challenge per hour (SMS-pumping guard)

// app/Config/Auth.php
public array $actions = [
    'register' => null,
    'login'    => \Daycry\Auth\Authentication\Actions\Sms2FA::class,
];
```

`Sms2FA` is one login action like `Totp2FA` or `Webauthn2FA`; only one class
can be the `login` action. Users without a verified phone sign in normally.

### Bind an SMS transport

The library ships **no** SMS transport. The default `smsSender` binding,
`NullSmsSender`, refuses to send and logs a configuration error, so enabling the
feature without a transport makes every send fail (`AuthFactors.smsSendFailed`).
Implement `Daycry\Auth\Interfaces\SmsSenderInterface` and override the service:

```php
// app/Libraries/TwilioSmsSender.php
namespace App\Libraries;

use Daycry\Auth\Interfaces\SmsSenderInterface;

final class TwilioSmsSender implements SmsSenderInterface
{
    public function send(string $phoneNumber, string $message): bool
    {
        $sid   = env('twilio.sid');
        $token = env('twilio.token');

        $response = service('curlrequest')->post(
            "https://api.twilio.com/2010-04-01/Accounts/{$sid}/Messages.json",
            [
                'auth'        => [$sid, $token],
                'form_params' => ['From' => env('twilio.from'), 'To' => $phoneNumber, 'Body' => $message],
                'http_errors' => false,
                'timeout'     => 5,
            ],
        );

        // Never log $message: it contains the one-time code.
        return $response->getStatusCode() === 201;
    }
}

// app/Config/Services.php
public static function smsSender(bool $getShared = true): \Daycry\Auth\Interfaces\SmsSenderInterface
{
    return $getShared ? static::getSharedInstance('smsSender') : new \App\Libraries\TwilioSmsSender();
}
```

The text is `AuthFactors.smsCodeMessage` (`{0}` = code, `{1}` = minutes);
override it in your language files.

## Phone enrolment

Routes (group `sms`, `auth:session` filter, added by `auth()->routes()` only
while the feature is enabled). Keep CSRF on; consider the `rates` filter (the
default `routeFilters['*'] = 'rates:auth'` applies).

| Method | Path | Name | Purpose |
|---|---|---|---|
| GET | `account/security/phone` | `security-sms` | Status (masked), add/replace, verify and remove forms |
| POST | `account/security/phone` | `security-sms-add` | `phone` (+ `current_password`): store as pending, text a code |
| POST | `account/security/phone/verify` | `security-sms-verify` | `code`: the pending phone becomes the verified one |
| POST | `account/security/phone/resend` | `security-sms-resend` | Text a new code to the pending phone |
| POST | `account/security/phone/remove` | `security-sms-remove` | `current_password`: remove the phone |

- Numbers must be E.164 (`+` country code and number; spaces, dashes, dots
  and parentheses are ignored, a leading `00` becomes `+`).
- Adding/replacing and removing need re-authentication like other sensitive
  changes: the current password, or a recent interactive sign-in on a
  password-less account (`$passwordConfirmationLifetime`).
- A replacement stays pending while the old verified number keeps working;
  confirming it replaces the old one.
- Wrong codes also count towards the per-user lockout (`$userMaxAttempts`).
- With mandatory MFA, an unenrolled user may reach these routes to enrol, and
  removing the phone is refused while it is the only factor
  (`Auth.mfaLastFactorRequired`).
- With `Accept: application/json` every endpoint answers
  `{status, message, verifiedPhone, pendingPhone}` with **masked** numbers
  (`+34*******22`). Responses never contain the full number or a code.
- Events: `sms-phone-verified` and `sms-phone-removed` (`$user`); audit:
  `phone.verified`, `phone.removed` (masked number). Use the events to e-mail a
  security notice if you need one.

## Login flow

1. The password is accepted; `Sms2FA::createIdentity()` inserts the pending
   marker when SMS 2FA is enabled, the user has a verified phone and the device
   is not [trusted](10-totp-2fa.md#trust-this-device) (add `'sms_2fa'` to
   `AuthSecurity::$trustedDeviceActions` to allow that).
2. `auth/a/show` shows the masked number and a **Send code** button; nothing
   is texted before the user asks.
3. `auth/a/handle` texts the code (throttled) and shows the code form, which
   can resend.
4. `auth/a/verify` checks the code (or a [recovery code](18-mfa-policy.md#recovery-codes)
   when the user has any) through the shared second-factor verification: the
   per-user lockout applies, success completes the login, records the
   mandatory-MFA proof and fires `two-factor-verified`.

A verified phone counts as an enrolled factor for
[mandatory MFA](18-mfa-policy.md) and for the
[single-factor password profile](17-security-hardening.md#nist-sp-800-63b-4-password-profile)
only while the feature is enabled. SMS is not offered on the step-up
confirmation page (`auth/confirm-password`).

## Storage and privacy

| Identity type | Columns |
|---|---|
| `phone` | `name` = `verified` / `pending`; `secret` = number encrypted with `service('encrypter')`; `secret2` = code state of a pending enrolment |
| `sms_2fa` | Login marker: random `secret`, code state in `secret2`, `extra` = pending message |

Codes are stored only as salted SHA-256 hashes, expire after
`$smsCodeLifetime`, are single use, are voided after `$smsCodeMaxAttempts`
wrong guesses, and a failed transport voids the code it generated. The account
export (`userDataExporter`) includes the masked number only; account deletion
(`userAnonymizer`) removes the phone with every other identity.

## Extending

- `service('smsTwoFactor')` (`Daycry\Auth\Interfaces\SmsTwoFactorInterface`,
  default `Daycry\Auth\Services\SmsTwoFactor` with protected hooks) owns
  enrolment, codes and masking.
- `$user->hasSmsTwoFactor()` / `$user->maskedSmsPhone()` (trait
  `HasSmsTwoFactor`).
- Views: `Auth::$views['action_sms_2fa']`, `['action_sms_2fa_verify']`,
  `['security_sms']`.
