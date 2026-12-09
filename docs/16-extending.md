# Extending the Library

Every extension point below works from your application. You don't fork the package or copy its classes. In order of preference:

1. **Configuration**: swap a class (`Auth::$authenticators`, `Auth::$actions`, `Auth::$userProvider`, `Auth::$views`, `AuthSecurity::$passwordValidators`, `AuthOAuth::$providers[...]['profileResolver']`).
2. **Service bindings**: replace a collaborator for the whole library.
3. **Events**: react to what happened without changing it.
4. **Subclassing**: override a protected hook in a controller, filter or authenticator.

---

## Service Bindings

These services are shared, and the library resolves them through `service()`. Override one in your `app/Config/Services.php` and every caller picks up your implementation:

| Service | Default class | Typical override |
|---------|---------------|------------------|
| `auditLogger` | `Services\AuditLogger` | Ship audit events to a SIEM or a queue, enrich metadata |
| `tokenEmailSender` | `Libraries\TokenEmailSender` | Queue magic-link, reset and e-mail-change mails, or use another transport |
| `securityNotifier` | `Libraries\SecurityNotifier` | Customise security notices (password changed, suspicious login, ...) |
| `passwordChangeRecorder` | `Services\PasswordChangeRecorder` | Extra side effects after any password change |
| `userAnonymizer` | `Services\UserAnonymizer` | Also scrub app-owned personal data on GDPR deletion |
| `accessTokenRepository` | `Models\AccessTokenRepository` | Token storage or lookup (used by the `tokens` authenticator) |
| `jwtTokenRepository` | `Models\JwtTokenRepository` | Refresh-token storage |
| `oauthTokenRepository` | `Models\OAuthTokenRepository` | OAuth identity storage (used by `OauthManager`) |
| `groupPermissionRepository` | `Authorization\GroupPermissionRepository` | RBAC pivot persistence |
| `webAuthnManager`, `webAuthnCredentialRepository`, ... | see [WebAuthn](15-webauthn.md) | Passkey ceremonies and storage |
| `captchaVerifier` | `Libraries\Captcha\HttpCaptchaVerifier` | Another CAPTCHA provider, metrics (see [CAPTCHA](24-captcha.md)) |
| `consentRepository` | `Models\ConsentRepository` | Consent history storage (see [Consent](25-consent.md)) |
| `organizationRepository`, `organizationContext`, `organizationInvitationMailer` | see [Organizations](32-organizations.md#extension-points) | Tenant storage, current organization, invitation e-mails |
| `ssoManager`, `ssoConnectionRepository`, `ssoOidcClient`, `ssoSamlProvider` | see [Enterprise SSO](33-enterprise-sso.md#extension-points) | SAML/OIDC sign-in, connection storage |
| `scimProvisioner`, `scimTokenRepository` | see [SCIM](34-scim.md#extension-points) | SCIM Users/Groups, SCIM tokens |

```php
// app/Config/Services.php
namespace Config;

use App\Auth\QueuedTokenEmailSender;
use CodeIgniter\Config\BaseService;

class Services extends BaseService
{
    public static function tokenEmailSender(bool $getShared = true): QueuedTokenEmailSender
    {
        if ($getShared) {
            return static::getSharedInstance('tokenEmailSender');
        }

        return new QueuedTokenEmailSender();
    }
}
```

Your class should extend the default one, so the method signatures the library calls stay the same.

---

## A Custom User Class

Set `$returnType` on your user model and point `Auth::$userProvider` at it. Every authenticator and login flow then resolves users through that provider and returns your class: session, access-token, JWT (including refresh), basic-auth, magic link, OAuth and passkeys. That includes the hand-built hydration of e-mail login (`findByCredentials()`) and of the access-token lookup. Build an entity of the right class yourself with `UserModel::createUserEntity()`.

```php
class User extends \Daycry\Auth\Entities\User
{
    public function displayName(): string
    {
        return $this->username ?? $this->email;
    }
}

class UserModel extends \Daycry\Auth\Models\UserModel
{
    protected $returnType = User::class;
}
```

## User Provisioning

Set `Auth::$userProvider` to a provider implementing `UserProvisioningInterface` to support registration, OAuth account creation, LDAP and enterprise SSO just-in-time creation, and SCIM account creation. The standard `UserModel` already implements it. Providers for existing accounts can continue to implement only `UserProviderInterface`.

- `createUserEntity()` builds an unsaved instance of the provider's user class.
- `createUser()` persists the account, its supplied e-mail credentials and its default group, then returns the persisted entity with its ID and UUID. Use `ValidationException::forFields()` to return field errors to the registration form or JSON client.
- Implement `UserDirectoryInterface` for SCIM lookups by UUID and batched internal IDs.

The five flows open a transaction on the shared `Auth.DBGroup` connection. Use that connection for account and related writes so they can be rolled back together. The library stores consents, external identities and organization memberships through the repositories used by each flow. Configure compatible repositories and registration validation rules when changing the default storage schema. External writes on another connection require their own consistency strategy.

Register controller subclasses can customize `provisionRegistration()` for any provisioning provider. Existing `saveNewUser()` overrides continue to run for `UserModel` providers within the registration transaction.

---

## Events

Every event, with its arguments, is listed in [Logging → Available Events](07-logging.md#available-events). The ones added for extensions are:

| Event | Arguments |
|-------|-----------|
| `user-banned` / `user-unbanned` | `User $user` (+ `?string $message` for `user-banned`) |
| `user-locked` | `User $user`, `string $lockedUntil` |
| `two-factor-verified` / `two-factor-failed` | `User $user`, `string $type` (`totp`, `webauthn`) |
| `access-token-created` | `User $user`, `AccessToken $token` (a copy without `raw_token`) |
| `access-token-revoked` | `User $user`, `?AccessToken $token` (null when all tokens were revoked) |
| `captcha-failed` | `string $form`, `string $reason` (a `CaptchaVerifierInterface` constant) |
| `consent-accepted` / `consent-withdrawn` | `User $user`, `string $document` (+ `string $version` for `consent-accepted`) |
| `impersonation-started` / `impersonation-stopped` | `int\|string $impersonatorId`, `int\|string $targetId` (+ `string $reason` for `impersonation-stopped`) |

---

## Protected Hooks

Subclass the class, override the hook, then register your subclass: in `Auth::$authenticators`, the filter aliases, or your routes.

| Class | Hooks |
|-------|-------|
| `Authenticators\Session` | `createLockoutManager()`, `createDeviceSessionRecorder()`, `createActionCoordinator()`, `beginSession()`, `issueRememberMeToken()`, `checkLdapCredentials()`, `ssoEnforcement()`, `maybeFireSuspiciousLogin()`, `maybeRecheckPwnedOnLogin()` |
| `Authenticators\StatelessAuthenticator` (`AccessToken`, `JWT`) | `getTokenFromRequest()`, `resolveTokenCredentials()`, `noTokenResult()`, `getLogCredentials()`; `AccessToken::tokenRepository()` |
| `Actions\AbstractAction` (custom 2FA / activation actions) | `verifySecondFactor()`, `insertPendingMarker()`, `sendActionEmail()`, `requirePendingUser()` |
| `Libraries\Oauth\OauthManager` | `processUser()`, `registerUser()`, `linkProviderToUser()`, `buildIdentityExtra()`, `refreshIdentity()`, `createIdentity()`, `fetchProfileFields()`, `getRepository()`; `$providerMap` |
| `Controllers\PasswordResetController` | `getResetValidationRules()`, `resetFormUrl()` |
| `Controllers\MagicLinkController` | `magicLinkDisabled()`, `failLinkVerification()`, `completeMagicLogin()` |
| `Controllers\WebAuthnController` | `enabled()`, `manager()`, `error()`, `withToken()`, `credentialJson()` |
| `Controllers\Admin\*Controller` | `findGroupOr404()`, `findPermOr404()`, `findUserOr404()` |
| `Filters\AuthFilter` | `determineAuthenticator()`, `handleSessionAuthentication()`, `handleTokenAuthentication()`, `validateAccessToken()` |
| `Filters\AbstractAuthFilter` (`group`, `permission`, `gate`, `token-scope`) | `isAuthorized()`, `redirectToDeniedUrl()`, `handleUnauthenticated()` |
| `Filters\RatesFilter`, `BasicAuthFilter`, `PasswordConfirmFilter`, `TokenScopeFilter` | `applyArguments()` / `parsePeriod()` / `buildLimitedUri()`; `extractCredentials()` / `resolveUser()` / `challenge()`; `confirmedRecently()`; `resolveCurrentAccessToken()` |
| `Commands\BaseCommand` | `resolveTargetUser()` (`-e` / `-i` options) |

`Session::check()` evaluates the account credentials. `Session::attempt()` also
starts sign-in and coordinates the configured post-authentication action.
The session stores the user ID and pending action under
`Auth::$sessionConfig['field']`.

!!! example "Accept a passkey as proof of presence"
    ```php
    class PasskeyAwarePasswordConfirmFilter extends \Daycry\Auth\Filters\PasswordConfirmFilter
    {
        protected function confirmedRecently(int $lifetime): bool
        {
            return parent::confirmedRecently($lifetime)
                || (time() - (int) session('passkey_verified_at')) <= $lifetime;
        }
    }
    ```

---

## Custom Post-Login Actions

Extend `Authentication\Actions\AbstractAction`, set `$type` to an `IdentityType` value, and register it in `Auth::$actions['login']` or `['register']`. For a second factor, `verify()` is usually one call:

```php
public function verify(IncomingRequest $request)
{
    $code = (string) $request->getPost('token');

    return $this->verifySecondFactor(
        fn (User $user): bool => $this->sms->check($user, $code),
        'action_sms_verify',      // Auth::$views key of the form
        'App.invalidSmsCode',     // lang key flashed on a wrong code
    );
}
```

The `register` action requires e-mail activation when it is `EmailActivator` or a subclass of it. A custom action whose class name contains `Activator` also counts, for backward compatibility.

## Independent implementations

Core service bindings now return public interfaces. In particular, implement
`EmailDeliveryInterface` and override `emailDelivery` to change the transport
while keeping token creation and templates. Direct CodeIgniter Email remains
the default. See [the upgrade guide](20-upgrading-auth.md#replace-email-delivery)
and [API and extension contracts](19-api-and-extension-contracts.md).
