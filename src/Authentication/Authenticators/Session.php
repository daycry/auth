<?php

declare(strict_types=1);

/**
 * This file is part of Daycry Auth.
 *
 * (c) Daycry <daycry9@proton.me>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Daycry\Auth\Authentication\Authenticators;

use CodeIgniter\Config\Factories;
use CodeIgniter\Events\Events;
use CodeIgniter\Exceptions\LogicException;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\Request;
use CodeIgniter\HTTP\ResponseInterface;
use Config\Security;
use Config\Services;
use Daycry\Auth\Authentication\Passwords;
use Daycry\Auth\Authentication\Passwords\PwnedValidator;
use Daycry\Auth\Authentication\Services\DeviceSessionRecorder;
use Daycry\Auth\Authentication\Services\ImpersonationPolicy;
use Daycry\Auth\Authentication\Services\PendingActionCoordinator;
use Daycry\Auth\Authentication\Services\RememberMe;
use Daycry\Auth\Authentication\Services\SuspiciousLoginDetector;
use Daycry\Auth\Authentication\Services\UserLockoutManager;
use Daycry\Auth\Config\AuthSecurity;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserIdentity;
use Daycry\Auth\Enums\AuthenticationState;
use Daycry\Auth\Enums\IdentityType;
use Daycry\Auth\Exceptions\AuthenticationException;
use Daycry\Auth\Exceptions\ImpersonationException;
use Daycry\Auth\Exceptions\InvalidArgumentException;
use Daycry\Auth\Exceptions\SecurityException;
use Daycry\Auth\Interfaces\ActionInterface;
use Daycry\Auth\Interfaces\AuthenticatorInterface;
use Daycry\Auth\Interfaces\LdapAuthenticatorInterface;
use Daycry\Auth\Interfaces\UserProviderInterface;
use Daycry\Auth\Models\LoginModel;
use Daycry\Auth\Models\RememberModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Result;
use Daycry\Auth\Services\AuditLogger;
use Daycry\Auth\Services\MfaPolicy;
use Throwable;

/**
 * @phpstan-consistent-constructor
 */
class Session extends Base implements AuthenticatorInterface
{
    /**
     * @var string Special ID Type.
     *             `username` is stored in `users` table, so no `auth_identities` record.
     */
    public const ID_TYPE_USERNAME = IdentityType::USERNAME->value;

    /**
     * Session key holding the Unix time of the last interactive sign-in.
     */
    public const AUTHENTICATED_AT_KEY = 'auth_authenticated_at';

    /**
     * Session key holding the state of an administrator impersonation.
     */
    public const IMPERSONATION_KEY = 'auth_impersonation';

    // Identity types
    public const ID_TYPE_EMAIL_PASSWORD = IdentityType::EMAIL_PASSWORD->value;
    public const ID_TYPE_MAGIC_LINK     = IdentityType::MAGIC_LINK->value;
    public const ID_TYPE_MAGIC_CODE     = IdentityType::MAGIC_CODE->value;
    public const ID_TYPE_EMAIL_2FA      = IdentityType::EMAIL_2FA->value;
    public const ID_TYPE_EMAIL_ACTIVATE = IdentityType::EMAIL_ACTIVATE->value;

    /**
     * The User auth state
     */
    private AuthenticationState $userState = AuthenticationState::UNKNOWN;

    /**
     * Should the user be remembered?
     */
    protected bool $shouldRemember = false;

    /**
     * Manages per-user account lockout after repeated failed login attempts.
     */
    private readonly UserLockoutManager $lockoutManager;

    /**
     * Handles creation and termination of device session records.
     */
    private readonly DeviceSessionRecorder $deviceRecorder;

    /**
     * Coordinates post-authentication actions (Email2FA, EmailActivator, Totp2FA).
     */
    private readonly PendingActionCoordinator $actionCoordinator;

    public function __construct(
        UserProviderInterface $provider,
        Request $request,
        UserIdentityModel $userIdentityModel,
        LoginModel $loginModel,
        protected RememberMe $rememberMe,
    ) {
        $this->method = self::ID_TYPE_USERNAME;

        parent::__construct($provider, $request, $userIdentityModel, $loginModel);

        $this->lockoutManager    = $this->createLockoutManager($provider);
        $this->deviceRecorder    = $this->createDeviceSessionRecorder();
        $this->actionCoordinator = $this->createActionCoordinator($userIdentityModel);

        $this->checkSecurityConfig();
    }

    /**
     * Creates the per-user lockout manager. Override to customise lockout.
     */
    protected function createLockoutManager(UserProviderInterface $provider): UserLockoutManager
    {
        return new UserLockoutManager($provider);
    }

    /**
     * Creates the device-session recorder. Override to customise tracking.
     */
    protected function createDeviceSessionRecorder(): DeviceSessionRecorder
    {
        return new DeviceSessionRecorder();
    }

    /**
     * Creates the post-auth action coordinator. Override to customise how
     * pending actions are found and started.
     */
    protected function createActionCoordinator(UserIdentityModel $userIdentityModel): PendingActionCoordinator
    {
        return new PendingActionCoordinator($userIdentityModel);
    }

    public static function instance(UserProviderInterface $provider): static
    {
        /** @var RememberModel $rememberModel */
        $rememberModel = model(RememberModel::class);

        return new static(
            $provider,
            Services::request(),
            model(UserIdentityModel::class),
            model(LoginModel::class),
            new RememberMe($rememberModel),
        );
    }

    /**
     * Checks less secure Configuration.
     */
    private function checkSecurityConfig(): void
    {
        /** @var Security $securityConfig */
        $securityConfig = config('Security');

        if ($securityConfig->csrfProtection === 'cookie') {
            throw new SecurityException(
                'Config\Security::$csrfProtection is set to \'cookie\'.'
                    . ' Same-site attackers may bypass the CSRF protection.'
                    . ' Please set it to \'session\'.',
            );
        }
    }

    /**
     * Sets the $shouldRemember flag
     */
    public function remember(bool $shouldRemember = true): self
    {
        $this->shouldRemember = $shouldRemember;

        return $this;
    }

    /**
     * Removes any remember-me tokens, if applicable.
     */
    public function forget(?User $user = null): void
    {
        $user ??= $this->user;
        if ($user === null) {
            return;
        }

        $this->rememberMe->purge($user);
    }

    /**
     * Attempts to authenticate a user with the given $credentials.
     * Logs the user in with a successful check.
     *
     * @phpstan-param array<string, mixed> $credentials Login fields (`email`|`username`, `password`)
     */
    public function attempt(array $credentials = []): Result
    {
        $result = $this->checkLogin($credentials);

        if (! $result->isOK()) {
            // Listeners get the identifier fields, never the password.
            unset($credentials['password']);

            Events::trigger('failedLogin', $credentials);
        }

        return $result;
    }

    /**
     * Checks a user's $credentials to see if they match an
     * existing user.
     *
     * @phpstan-param array<string, mixed> $credentials Login fields (`email`|`username`, `password`)
     */
    public function check(array $credentials = []): Result
    {
        // Can't validate without a password.
        if (empty($credentials['password']) || count($credentials) < 2) {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.badAttempt'),
            ]);
        }

        // Remove the password from credentials so we can
        // check afterword.
        $givenPassword = $credentials['password'];
        unset($credentials['password']);

        // Enterprise SSO enforcement by e-mail domain, before any account
        // lookup (the answer depends on the domain only: no enumeration).
        $ssoRequired = $this->ssoEnforcement(isset($credentials['email']) ? (string) $credentials['email'] : null);
        if ($ssoRequired instanceof Result) {
            return $ssoRequired;
        }

        // Find the existing user
        $user = $this->provider->findByCredentials($credentials);

        // LDAP / Active Directory accounts are verified by the directory.
        $ldapResult = $this->checkLdapCredentials($credentials, (string) $givenPassword, $user);
        if ($ldapResult instanceof Result) {
            $ldapUser = $ldapResult->extraInfo();
            if ($ldapResult->isOK() && $ldapUser instanceof User) {
                return $this->ssoEnforcement($ldapUser->getEmail()) ?? $ldapResult;
            }

            return $ldapResult;
        }

        if ($user === null) {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.badAttempt'),
            ]);
        }

        // Check per-user lockout (independent of IP-based blocking)
        $lockoutResult = $this->lockoutManager->isLockedOut($user);
        if ($lockoutResult !== null) {
            return $lockoutResult;
        }

        /** @var Passwords $passwords */
        $passwords = service('passwords');

        // Now, try matching the passwords.
        if (! $passwords->verify($givenPassword, $user->password_hash)) {
            $this->lockoutManager->recordFailedAttempt($user);

            return new Result([
                'success' => false,
                'reason'  => lang('Auth.invalidPassword'),
            ]);
        }

        // Username sign-in: the e-mail is known only now. Checked after the
        // password so the refusal cannot be used to probe usernames.
        if (! isset($credentials['email'])) {
            $ssoRequired = $this->ssoEnforcement($user->getEmail());
            if ($ssoRequired instanceof Result) {
                return $ssoRequired;
            }
        }

        // Check to see if the password needs to be rehashed.
        // This would be due to the hash algorithm or hash
        // cost changing since the last time that a user
        // logged in.
        if ($passwords->needsRehash($user->password_hash)) {
            $user->password_hash = $passwords->hash($givenPassword);
            $this->provider->save($user);
        }

        // Optional HIBP recheck on login: if the user's *current* password is
        // present in a known breach corpus, force a reset on next request.
        // Opt-in to avoid blocking login when HIBP is slow / unreachable.
        $this->maybeRecheckPwnedOnLogin($user, $givenPassword);

        return new Result([
            'success'   => true,
            'extraInfo' => $user,
        ]);
    }

    /**
     * LDAP credential source (`service('ldapAuthenticator')`, see
     * docs/23-ldap.md). Returns null when the directory is not responsible for
     * these credentials (LDAP disabled, or an unlinked local account while
     * `AuthLdap::$fallbackToLocal`), so the local password check runs.
     * Otherwise returns the final Result: lockout is enforced and failures are
     * counted for an existing account, and a success carries the local user.
     *
     * @param array<string, mixed> $credentials Identifier fields (password removed)
     */
    protected function checkLdapCredentials(array $credentials, string $password, ?User $user): ?Result
    {
        /** @var LdapAuthenticatorInterface $ldap */
        $ldap = service('ldapAuthenticator');

        if (! $ldap->isEnabled() || ! $ldap->handles($credentials, $user)) {
            return null;
        }

        if ($user instanceof User && ($locked = $this->lockoutManager->isLockedOut($user)) !== null) {
            return $locked;
        }

        $resolved = $ldap->authenticate($credentials, $password, $user);

        if (! $resolved instanceof User) {
            if ($user instanceof User) {
                $this->lockoutManager->recordFailedAttempt($user);
            }

            return new Result([
                'success' => false,
                'reason'  => lang('Auth.badAttempt'),
            ]);
        }

        if ($user === null && ($locked = $this->lockoutManager->isLockedOut($resolved)) !== null) {
            return $locked;
        }

        return new Result([
            'success'   => true,
            'extraInfo' => $resolved,
        ]);
    }

    /**
     * Enterprise SSO enforcement (`AuthOrganizations` connections with
     * `enforce`): members of those e-mail domains must sign in through their
     * identity provider, so password sign-in is refused with a pointer to SSO.
     * A no-op while organizations or SSO are disabled.
     */
    protected function ssoEnforcement(?string $email): ?Result
    {
        if ($email === null || $email === '' || ! (bool) (setting('AuthOrganizations.enabled') ?? false) || ! (bool) (setting('AuthOrganizations.ssoEnabled') ?? false)) {
            return null;
        }

        if (service('ssoManager')->enforcedConnectionFor($email) === null) {
            return null;
        }

        return new Result([
            'success' => false,
            'reason'  => lang('AuthOrganizations.ssoRequired'),
        ]);
    }

    /**
     * Runs PwnedValidator against the just-verified password (when the
     * setting is enabled). On a hit, sets force_reset on the email_password
     * identity so the user is sent to /auth/force-reset on the next request.
     *
     * Failures inside the validator are caught — login MUST NOT break if HIBP
     * is unreachable; the worst-case is "no recheck this login".
     */
    protected function maybeRecheckPwnedOnLogin(User $user, string $givenPassword): void
    {
        if (! (bool) (setting('AuthSecurity.recheckPwnedOnLogin') ?? false)) {
            return;
        }

        try {
            $validator = new PwnedValidator(
                config(AuthSecurity::class),
            );

            $result = $validator->check($givenPassword, $user);

            if (! $result->isOK()) {
                $user->forcePasswordReset();
            }
        } catch (Throwable $e) {
            log_message('warning', 'Pwned recheck on login skipped: {message}', [
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * Returns the current pending login User.
     */
    public function getPendingUser(): ?User
    {
        $this->checkUserState();

        if ($this->userState === AuthenticationState::PENDING) {
            return $this->user;
        }

        return null;
    }

    /**
     * Exposes the per-user lockout manager so post-auth actions (e.g. the TOTP
     * second factor) can apply the same brute-force throttling that guards
     * password authentication.
     */
    public function getLockoutManager(): UserLockoutManager
    {
        return $this->lockoutManager;
    }

    /**
     * Returns an action object from the session data
     */
    public function getAction(): ?ActionInterface
    {
        /** @var class-string<ActionInterface>|null $actionClass */
        $actionClass = $this->getSessionKey('auth_action');

        if ($actionClass === null) {
            return null;
        }

        return Factories::actions($actionClass); // @phpstan-ignore-line
    }

    /**
     * Check token in Action
     *
     * @param string $token Token to check
     */
    public function checkAction(UserIdentity $identity, string $token): bool
    {
        $user = ($this->loggedIn() || $this->isPending()) ? $this->user : null;

        if ($user === null) {
            throw new LogicException('Cannot get the User.');
        }

        if ($token === '' || $token === '0' || ! hash_equals((string) $identity->secret, $token)) {
            return false;
        }

        // On success - remove the identity
        $this->userIdentityModel->deleteIdentitiesByType($user, $identity->type);

        $this->user = $user;

        // Also clears the pending-action session keys.
        $this->completeLogin($user);

        return true;
    }

    /**
     * Removes the pending post-auth action state in a single session write.
     */
    private function clearAuthActionSession(): void
    {
        $sessionUserInfo = $this->getSessionUserInfo();
        unset($sessionUserInfo['auth_action'], $sessionUserInfo['auth_action_message']);
        session()->set(setting('Auth.sessionConfig')['field'], $sessionUserInfo);
    }

    /**
     * Whether `Auth::$sessionConfig['trackDeviceSessions']` is on.
     */
    private function tracksDeviceSessions(): bool
    {
        return (bool) (setting('Auth.sessionConfig')['trackDeviceSessions'] ?? false);
    }

    /**
     * Checks if the user is currently in pending login state.
     * They need to do an auth action.
     */
    public function isPending(): bool
    {
        $this->checkUserState();

        return $this->userState === AuthenticationState::PENDING;
    }

    /**
     * Checks if the visitor is anonymous. The user's id is unknown.
     * They are not logged in, are not in pending login state.
     */
    public function isAnonymous(): bool
    {
        $this->checkUserState();

        return $this->userState === AuthenticationState::ANONYMOUS;
    }

    /**
     * Returns pending login error message
     */
    public function getPendingMessage(): string
    {
        $this->checkUserState();

        return $this->getSessionKey('auth_action_message') ?? '';
    }

    /**
     * Logs the given user in.
     */
    public function login(User $user, bool $actions = true): void
    {
        // Force-login path (no post-auth actions) — used by loginById().
        if (! $actions) {
            $this->forceLoginWithoutActions($user);

            return;
        }

        $this->user = $user;

        // Reset per-user failed login counter on successful login
        $this->lockoutManager->resetOnSuccess($user);

        // Update the user's last used date on their password identity.
        $identity = $user->getEmailIdentity();
        if ($identity instanceof UserIdentity) {
            $this->userIdentityModel->touchIdentity($identity);
        }

        // Set auth action from database.
        $this->setAuthAction();

        // If an action has been defined for login, start it up.
        $this->startUpAction('login', $user);

        $this->beginSession($user);

        if (! $this->hasAction()) {
            $this->completeLogin($user);
        }
    }

    /**
     * Completes login immediately, bypassing the post-auth action system.
     *
     * Throws when the user still has a pending action (identity row or
     * `auth_action` in session) — those callers must use the action flow.
     */
    private function forceLoginWithoutActions(User $user): void
    {
        $this->user = $user;

        // Reset per-user failed login counter on successful login
        $this->lockoutManager->resetOnSuccess($user);

        // Check identities for actions
        if ($this->getIdentitiesForAction($user) !== []) {
            throw new LogicException(
                'The user has identities for action, so cannot complete login.'
                . ' If you want to start to login with auth action, use startLogin() instead.'
                . ' Or delete identities for action in database.'
                . ' user_id: ' . $user->id,
            );
        }
        // Check auth_action in Session
        if ($this->getSessionKey('auth_action')) {
            throw new LogicException(
                'The user has auth action in session, so cannot complete login.'
                . ' If you want to start to login with auth action, use startLogin() instead.'
                . ' Or delete `auth_action` and `auth_action_message` in session data.'
                . ' user_id: ' . $user->id,
            );
        }

        $this->beginSession($user);

        $this->completeLogin($user);
    }

    /**
     * Shared session-establishment tail: start the login session and issue the
     * remember-me token if requested.
     */
    protected function beginSession(User $user): void
    {
        $this->startLogin($user);

        $this->issueRememberMeToken();
    }

    /**
     * Logs the current user out.
     */
    public function logout(): void
    {
        $this->checkUserState();

        if ($this->user === null) {
            return;
        }

        // Logging out of an impersonated account returns to the administrator.
        if (is_array(session(self::IMPERSONATION_KEY))) {
            $this->stopImpersonating('logout');

            return;
        }

        service('oidcLogoutManager')->forgetCurrentSession();

        // Terminate the device session record if tracking is enabled
        if ($this->tracksDeviceSessions()) {
            $this->deviceRecorder->terminateCurrentSession();
        }

        // Destroy the session data - but ensure a session is still
        // available for flash messages, etc.
        /** @var \CodeIgniter\Session\Session $session */
        $session = session();

        foreach (array_keys($session->get()) as $key) {
            $session->remove($key);
        }

        // Regenerate the session ID for a touch of added safety.
        $session->regenerate(true);

        // Take care of any remember-me functionality
        $this->rememberMe->purge($this->user);

        // Trigger logout event
        Events::trigger('logout', $this->user);

        $this->user      = null;
        $this->userState = AuthenticationState::ANONYMOUS;
    }

    /**
     * Returns the current user instance.
     */
    public function getUser(): ?User
    {
        $this->checkUserState();

        if ($this->userState === AuthenticationState::LOGGED_IN) {
            return $this->user;
        }

        return null;
    }

    /**
     * Logs a user in based on their ID.
     *
     * @param int|string $userId
     */
    public function loginById($userId): void
    {
        $user = $this->provider->findById($userId);

        if (! $user instanceof User) {
            throw AuthenticationException::forInvalidUser();
        }

        $this->forceLoginWithoutActions($user);
    }

    /**
     * Gets identities for action
     *
     * @return list<UserIdentity>
     */
    private function getIdentitiesForAction(User $user): array
    {
        return $this->actionCoordinator->getIdentitiesForAction($user);
    }

    /**
     * Completes login process
     */
    public function completeLogin(User $user): void
    {
        // Ensure no pending-action state survives in the session.
        // This is critical for actions (e.g. Totp2FA) that call
        // completeLogin() directly after verifying their own code,
        // because those actions don't go through checkAction().
        $this->clearAuthActionSession();

        $this->userState = AuthenticationState::LOGGED_IN;

        // When the user last proved who they are interactively (password,
        // OAuth, magic link, 2FA...). Remember-me auto-logins do not pass
        // through here, so they never refresh it. Used to require a recent
        // sign-in for sensitive changes on password-less accounts.
        session()->set(self::AUTHENTICATED_AT_KEY, time());

        // a successful login
        Events::trigger('login', $user);

        // Suspicious-login detection: compare this login's IP/UA against the
        // user's recent history. On a hit, fire `suspicious-login` event +
        // audit log so callers can email the user, alert oncall, etc.
        $this->maybeFireSuspiciousLogin($user);
    }

    /**
     * Runs the {@see SuspiciousLoginDetector} when the feature is enabled.
     * Failures are logged but never propagate.
     */
    protected function maybeFireSuspiciousLogin(User $user): void
    {
        if (! (bool) (setting('AuthSecurity.suspiciousLoginAlerts') ?? false)) {
            return;
        }

        try {
            /** @var IncomingRequest $request */
            $request = service('request');
            $ip      = (string) $request->getIPAddress();
            $ua      = (string) $request->getUserAgent();

            $flags = (new SuspiciousLoginDetector())
                ->analyse($user, $ip, $ua === '' ? null : $ua);

            if ($flags === []) {
                return;
            }

            service('auditLogger')->record(
                AuditLogger::EVENT_SUSPICIOUS_LOGIN,
                (int) $user->id,
                ['flags' => $flags, 'ip' => $ip, 'user_agent' => $ua],
            );

            Events::trigger('suspicious-login', $user, $flags, $ip, $ua);
        } catch (Throwable $e) {
            log_message('warning', 'SuspiciousLogin handling failed: {message}', [
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * Has Auth Action?
     *
     * @param int|string|null $userId Provide user id only when checking a
     *                                not-logged-in user
     *                                (e.g. user who tries magic-link login)
     */
    public function hasAction($userId = null): bool
    {
        // Check not-logged-in user
        if ($userId !== null) {
            $user = $this->provider->findById($userId);

            // Check identities for actions (unknown or deleted ids have none)
            if ($user !== null && $this->getIdentitiesForAction($user) !== []) {
                // Make pending login state
                $this->user = $user;
                $this->setSessionKey('id', $user->id);
                $this->setAuthAction();

                return true;
            }
        }

        // Check the Session
        if ($this->getSessionKey('auth_action')) {
            return true;
        }

        // Check the database
        return $this->setAuthAction();
    }

    /**
     * Issues (or clears) the remember-me cookie after a login and runs the
     * optional purge of expired tokens.
     */
    protected function issueRememberMeToken(): void
    {
        if ($this->shouldRemember && setting('Auth.sessionConfig')['allowRemembering']) {
            $this->rememberMe->rememberUser($this->user);

            // Reset so it doesn't mess up future calls.
            $this->shouldRemember = false;
        } elseif (! in_array($this->rememberMe->getRememberMeToken(), [null, '', '0'], true)) {
            $this->rememberMe->removeKey();
        }

        // Maintenance only (expiry is enforced at validation time), so it
        // runs on a `rememberMePurgeChance` % chance (default 0: schedule
        // `php spark auth:purge` instead).
        if (random_int(1, 100) <= (int) setting('AuthSecurity.rememberMePurgeChance')) {
            $this->rememberMe->purgeOldTokens();
        }
    }

    /**
     * If an action has been defined, start it up.
     *
     * @param string $type 'register', 'login'
     *
     * @return bool If the action has been defined or not.
     */
    public function startUpAction(string $type, User $user): bool
    {
        $activated = $this->actionCoordinator->activateAction($type, $user);

        if (! $activated) {
            // Action was skipped or not configured — clear any stale session state
            $this->clearAuthActionSession();

            return false;
        }

        $this->setAuthAction();

        return true;
    }

    /**
     * Checks if the user is currently logged in.
     */
    public function loggedIn(): bool
    {
        $this->checkUserState();

        return $this->userState === AuthenticationState::LOGGED_IN;
    }

    /**
     * Checks User state
     */
    private function checkUserState(): void
    {
        if ($this->getSessionKey('id') !== null && ! $this->getSessionKey('auth_action') && $this->sessionTimedOut()) {
            if ($this->tracksDeviceSessions()) {
                $this->deviceRecorder->terminateCurrentSession();
            }
            $this->rememberMe->removeKey();
            $this->removeSessionUserInfo();
            session()->remove([self::AUTHENTICATED_AT_KEY, self::IMPERSONATION_KEY, 'auth_mfa_user', 'auth_mfa_at', 'password_confirmed_at', 'auth_step_up_user', 'auth_session_started_at', 'auth_last_activity_at']);
            session()->set('auth_session_expired', true);
            $this->user      = null;
            $this->userState = AuthenticationState::ANONYMOUS;

            return;
        }

        if ($this->userState !== AuthenticationState::UNKNOWN) {
            // Checked already.
            return;
        }

        /** @var int|string|null $userId */
        $userId = $this->getSessionKey('id');

        // Has User Info in Session.
        if ($userId !== null) {
            $this->user = $this->provider->findById($userId);

            if ($this->user === null) {
                // The user is deleted.
                $this->userState = AuthenticationState::ANONYMOUS;

                // Remove User Info in Session.
                $this->removeSessionUserInfo();

                return;
            }

            // If having `auth_action`, it is pending.
            if ($this->getSessionKey('auth_action')) {
                $this->userState = AuthenticationState::PENDING;

                return;
            }

            // When device-session tracking is on, the live PHP session must still
            // map to an active (non-revoked) device-session row. This makes remote
            // "revoke" and concurrent-session eviction actually invalidate the
            // session instead of only flipping a DB column.
            if (
                ($this->tracksDeviceSessions()
                && ! $this->deviceRecorder->isCurrentSessionActive())
                || ! $this->isProviderSessionActive()
            ) {
                $this->userState = AuthenticationState::ANONYMOUS;
                $this->removeSessionUserInfo();

                return;
            }

            $this->userState = AuthenticationState::LOGGED_IN;

            if (is_array(session(self::IMPERSONATION_KEY))) {
                $this->enforceImpersonationLimits();
            }

            return;
        }

        // No User Info in Session.
        // Check remember-me token.
        if (setting('Auth.sessionConfig')['allowRemembering'] && ! session('auth_session_expired')) {
            if ($this->checkRememberMe()) {
                $this->setAuthAction();
            }

            return;
        }

        $this->userState = AuthenticationState::ANONYMOUS;
    }

    /**
     * False when an OpenID provider ended this session through back-channel
     * logout (`service('oidcLogoutManager')`; a no-op for other sessions).
     */
    protected function isProviderSessionActive(): bool
    {
        return service('oidcLogoutManager')->isCurrentSessionActive();
    }

    /**
     * Authentication lifetime is independent of the PHP session storage TTL.
     * Missing stamps on sessions created before this release are initialized
     * on their first request, so enabling a timeout has a bounded grace period.
     */
    protected function sessionTimedOut(): bool
    {
        $config   = setting('Auth.sessionConfig');
        $now      = time();
        $started  = (int) (session('auth_session_started_at') ?? $now);
        $last     = (int) (session('auth_last_activity_at') ?? $now);
        $idle     = (int) ($config['idleTimeout'] ?? 0);
        $absolute = (int) ($config['absoluteTimeout'] ?? 0);
        if (($idle > 0 && $now - $last >= $idle) || ($absolute > 0 && $now - $started >= $absolute)) {
            return true;
        }
        session()->set('auth_session_started_at', $started);
        session()->set('auth_last_activity_at', $now);

        return false;
    }

    /**
     * Finds an identity for actions from database, and sets the identity
     * that is found first in the session.
     *
     * @return bool true if the action is set in the session.
     */
    private function setAuthAction(): bool
    {
        if ($this->user === null) {
            return false;
        }

        $pending = $this->actionCoordinator->findPendingAction($this->user);

        if ($pending === null) {
            return false;
        }

        $this->userState = AuthenticationState::PENDING;

        $this->setSessionKey('auth_action', $pending['actionClass']);
        $this->setSessionKey('auth_action_message', $pending['message']);

        return true;
    }

    /**
     * Sets the key value in Session User Info
     *
     * @param int|string|null $value
     */
    private function setSessionKey(string $key, $value): void
    {
        $sessionUserInfo       = $this->getSessionUserInfo();
        $sessionUserInfo[$key] = $value;
        session()->set(setting('Auth.sessionConfig')['field'], $sessionUserInfo);
    }

    /**
     * @return bool true if logged in by remember-me token.
     */
    private function checkRememberMe(): bool
    {
        $token = $this->rememberMe->check();

        if ($token === null) {
            $this->userState = AuthenticationState::ANONYMOUS;

            return false;
        }

        $absolute = (int) (setting('Auth.sessionConfig')['absoluteTimeout'] ?? 0);
        $issued   = isset($token->created_at) ? strtotime((string) $token->created_at) : false;
        if ($absolute > 0 && ($issued === false || time() - $issued >= $absolute)) {
            $this->rememberMe->removeKey();
            $this->userState = AuthenticationState::ANONYMOUS;

            return false;
        }

        $user = $this->provider->findById($token->user_id);

        // A deleted or banned user must not be signed back in by the cookie.
        if ($user === null || $user->isBanned()) {
            $this->userState = AuthenticationState::ANONYMOUS;

            // Remove remember-me cookie.
            $this->rememberMe->removeKey();

            return false;
        }

        $this->startLogin($user);

        // Refreshing the cookie may extend its storage TTL, but never the
        // absolute authentication lifetime measured from its initial issue.
        if ($absolute > 0) {
            session()->set('auth_session_started_at', $issued);
        }

        $this->rememberMe->refresh($token);

        $this->userState = AuthenticationState::LOGGED_IN;

        return true;
    }

    /**
     * Starts login process
     */
    public function startLogin(User $user): void
    {
        /** @var int|string|null $userId */
        $userId = $this->getSessionKey('id');

        // Check if already logged in.
        if ($userId !== null) {
            throw new LogicException(
                'The user has User Info in Session, so already logged in or in pending login state.'
                    . ' If a logged in user logs in again with other account, the session data of the previous'
                    . ' user will be used as the new user.'
                    . ' Fix your code to prevent users from logging in without logging out or delete the session data.'
                    . ' user_id: ' . $userId,
            );
        }

        $this->user = $user;

        session()->remove(['auth_mfa_user', 'auth_mfa_at', 'password_confirmed_at', 'auth_step_up_user', self::AUTHENTICATED_AT_KEY, self::IMPERSONATION_KEY, 'auth_session_expired', 'auth_oidc']);
        session()->set('auth_session_started_at', time());
        session()->set('auth_last_activity_at', time());

        // Regenerate the session ID to help protect against session fixation
        if (ENVIRONMENT !== 'testing') {
            session()->regenerate(true);

            // Regenerate CSRF token even if `security.regenerate = false`.
            Services::security()->generateHash();
        }

        // Let the session know we're logged in
        $this->setSessionKey('id', $user->id);

        // Track the device session if enabled
        if ($this->tracksDeviceSessions()) {
            $this->deviceRecorder->recordSession($user, $this->request->getIPAddress());
        }

        /** @var ResponseInterface $response */
        $response = service('response');

        // When logged in, ensure cache control headers are in place
        $response->noCache();
    }

    /**
     * Creates the user-level impersonation rules. Override to add rules.
     */
    protected function createImpersonationPolicy(): ImpersonationPolicy
    {
        return new ImpersonationPolicy();
    }

    /**
     * Signs the current (administrator) user in as $target without a login of
     * the target: no remember-me token, no device session, no `login` event.
     * The session id is regenerated and every step-up / MFA proof is dropped.
     *
     * @throws ImpersonationException When any rule refuses it
     */
    public function impersonate(User $target): void
    {
        $config = ImpersonationPolicy::config();

        if (! $config['enabled']) {
            throw ImpersonationException::because(ImpersonationException::DISABLED);
        }

        if (! $this->loggedIn() || ! $this->user instanceof User) {
            throw ImpersonationException::because(ImpersonationException::NOT_AUTHENTICATED);
        }

        if (is_array(session(self::IMPERSONATION_KEY))) {
            throw ImpersonationException::because(ImpersonationException::NESTED);
        }

        $impersonator = $this->user;

        // A session restored from a remember-me cookie never carries this stamp.
        if ((int) session(self::AUTHENTICATED_AT_KEY) <= 0) {
            throw ImpersonationException::because(ImpersonationException::NOT_INTERACTIVE);
        }

        $policy = $this->createImpersonationPolicy();

        if (! $policy->mayImpersonate($impersonator)) {
            throw ImpersonationException::because(ImpersonationException::FORBIDDEN);
        }

        if ($config['requireRecentConfirmation'] && ! $this->hasFreshConfirmation($impersonator)) {
            throw ImpersonationException::because(ImpersonationException::CONFIRMATION_REQUIRED);
        }

        $denial = $policy->denial($impersonator, $target);
        if ($denial !== null) {
            throw ImpersonationException::because($denial);
        }

        $state = [
            'impersonator_id'  => $impersonator->id,
            'target_id'        => $target->id,
            'started_at'       => time(),
            'authenticated_at' => (int) session(self::AUTHENTICATED_AT_KEY),
            'mfa_user'         => session(MfaPolicy::PROOF_USER_KEY),
            'mfa_at'           => session(MfaPolicy::PROOF_AT_KEY),
        ];

        $this->regenerateImpersonationSession();

        session()->remove([MfaPolicy::PROOF_USER_KEY, MfaPolicy::PROOF_AT_KEY, 'password_confirmed_at', 'auth_step_up_user', self::AUTHENTICATED_AT_KEY]);
        session()->set(self::IMPERSONATION_KEY, $state);
        session()->set('auth_last_activity_at', time());
        $this->setSessionKey('id', $target->id);

        $this->user           = $target;
        $this->userState      = AuthenticationState::LOGGED_IN;
        $this->shouldRemember = false;

        service('auditLogger')->record(
            AuditLogger::EVENT_IMPERSONATION_STARTED,
            (int) $target->id,
            ['max_duration' => $config['maxDuration']],
            (int) $impersonator->id,
        );

        Events::trigger('impersonation-started', $impersonator->id, $target->id);
    }

    /**
     * Ends the impersonation and signs the administrator back in (new session
     * id, their own sign-in time and MFA proof restored, step-up not). When
     * the administrator no longer exists or is banned, the whole session is
     * signed out instead. No-op when not impersonating.
     *
     * @param string $reason 'manual', 'expired', 'logout', 'disabled' (recorded in the audit log and event)
     */
    public function stopImpersonating(string $reason = 'manual'): void
    {
        $state = session(self::IMPERSONATION_KEY);

        if (! is_array($state)) {
            return;
        }

        $impersonator = $this->provider->findById($state['impersonator_id'] ?? 0);

        if (! $impersonator instanceof User || $impersonator->isBanned()) {
            $this->endImpersonatedSession($state);

            return;
        }

        $this->regenerateImpersonationSession();

        session()->remove([self::IMPERSONATION_KEY, MfaPolicy::PROOF_USER_KEY, MfaPolicy::PROOF_AT_KEY, 'password_confirmed_at', 'auth_step_up_user']);

        if ((int) ($state['authenticated_at'] ?? 0) > 0) {
            session()->set(self::AUTHENTICATED_AT_KEY, (int) $state['authenticated_at']);
        }

        if ((string) ($state['mfa_user'] ?? '') === (string) $impersonator->id && (int) ($state['mfa_at'] ?? 0) > 0) {
            session()->set(MfaPolicy::PROOF_USER_KEY, (string) $impersonator->id);
            session()->set(MfaPolicy::PROOF_AT_KEY, (int) $state['mfa_at']);
        }

        session()->set('auth_last_activity_at', time());
        $this->setSessionKey('id', $impersonator->id);

        $this->user      = $impersonator;
        $this->userState = AuthenticationState::LOGGED_IN;

        $this->recordImpersonationStopped($state, $reason);
    }

    /**
     * Whether an administrator is currently impersonating the signed-in user.
     */
    public function isImpersonating(): bool
    {
        return $this->loggedIn() && is_array(session(self::IMPERSONATION_KEY));
    }

    /**
     * The administrator behind the current impersonation, or null.
     */
    public function getImpersonator(): ?User
    {
        if (! $this->isImpersonating()) {
            return null;
        }

        $state = session(self::IMPERSONATION_KEY);

        return $this->provider->findById($state['impersonator_id'] ?? 0);
    }

    /**
     * Unix time at which the current impersonation expires, or null.
     */
    public function impersonationExpiresAt(): ?int
    {
        if (! $this->isImpersonating()) {
            return null;
        }

        $state = session(self::IMPERSONATION_KEY);

        return (int) ($state['started_at'] ?? 0) + ImpersonationPolicy::config()['maxDuration'];
    }

    /**
     * Applied on every request of an impersonation: the administrator must
     * still exist, not be banned and hold the permission (else the whole
     * session ends); expiry or a disabled feature returns to the administrator.
     */
    protected function enforceImpersonationLimits(): void
    {
        $state        = (array) session(self::IMPERSONATION_KEY);
        $config       = ImpersonationPolicy::config();
        $impersonator = $this->provider->findById($state['impersonator_id'] ?? 0);

        if (
            ! $impersonator instanceof User
            || $impersonator->isBanned()
            || ! $this->createImpersonationPolicy()->mayImpersonate($impersonator)
        ) {
            $this->endImpersonatedSession($state);

            return;
        }

        if (! $config['enabled']) {
            $this->stopImpersonating('disabled');

            return;
        }

        if (time() - (int) ($state['started_at'] ?? 0) >= $config['maxDuration']) {
            $this->stopImpersonating('expired');
        }
    }

    /**
     * Signs the whole session out (administrator revoked mid-impersonation).
     *
     * @param array<string, mixed> $state
     */
    protected function endImpersonatedSession(array $state): void
    {
        $this->recordImpersonationStopped($state, 'revoked');

        if ($this->tracksDeviceSessions()) {
            $this->deviceRecorder->terminateCurrentSession();
        }

        /** @var \CodeIgniter\Session\Session $session */
        $session = session();

        foreach (array_keys((array) $session->get()) as $key) {
            $session->remove($key);
        }

        $session->regenerate(true);

        $this->user      = null;
        $this->userState = AuthenticationState::ANONYMOUS;
    }

    /**
     * @param array<string, mixed> $state
     */
    protected function recordImpersonationStopped(array $state, string $reason): void
    {
        $impersonatorId = $state['impersonator_id'] ?? null;
        $targetId       = $state['target_id'] ?? null;

        service('auditLogger')->record(
            AuditLogger::EVENT_IMPERSONATION_STOPPED,
            $targetId === null ? null : (int) $targetId,
            ['reason' => $reason],
            $impersonatorId === null ? null : (int) $impersonatorId,
        );

        Events::trigger('impersonation-stopped', $impersonatorId, $targetId, $reason);
    }

    /**
     * A step-up proof (auth/confirm-password) bound to $user within
     * AuthSecurity::$passwordConfirmationLifetime.
     */
    protected function hasFreshConfirmation(User $user): bool
    {
        $confirmedAt = (int) session('password_confirmed_at');
        $lifetime    = (int) (setting('AuthSecurity.passwordConfirmationLifetime') ?? 0);

        return (string) session('auth_step_up_user') === (string) $user->id
            && $confirmedAt > 0
            && $confirmedAt <= time()
            && $lifetime > 0
            && time() - $confirmedAt <= $lifetime;
    }

    /**
     * New session id (and CSRF hash) on every identity switch; the device
     * session row follows the new id.
     */
    protected function regenerateImpersonationSession(): void
    {
        $previousId = session_id();

        session()->regenerate(true);

        if (ENVIRONMENT !== 'testing') {
            Services::security()->generateHash();
        }

        if ($this->tracksDeviceSessions() && is_string($previousId) && $previousId !== '') {
            $this->deviceRecorder->rekeySession($previousId);
        }
    }

    /**
     * Removes User Info in Session
     */
    private function removeSessionUserInfo(): void
    {
        session()->remove(setting('Auth.sessionConfig')['field']);
    }

    /**
     * Gets the key value in Session User Info
     *
     * @return int|string|null
     */
    private function getSessionKey(string $key)
    {
        $sessionUserInfo = $this->getSessionUserInfo();

        return $sessionUserInfo[$key] ?? null;
    }

    /**
     * Gets User Info in Session
     */
    private function getSessionUserInfo(): array
    {
        return session(setting('Auth.sessionConfig')['field']) ?? [];
    }

    public function getLogCredentials(array $credentials): mixed
    {
        // Determine the type of ID we're using.
        // Standard fields would be email, username,
        // but any column within config('Auth')->validFields can be used.
        $field = array_intersect(service('settings')->get('Auth.validFields') ?? [], array_keys($credentials));

        if (count($field) !== 1) {
            throw new InvalidArgumentException('Invalid credentials passed to recordLoginAttempt.');
        }

        $field = array_pop($field);

        if (! in_array($field, ['email', 'username'], true)) {
            $this->authType = $field;
        } else {
            $this->authType = (! isset($credentials['email']) && isset($credentials['username']))
                ? self::ID_TYPE_USERNAME
                : self::ID_TYPE_EMAIL_PASSWORD;
        }

        return $credentials[$field];
    }
}
