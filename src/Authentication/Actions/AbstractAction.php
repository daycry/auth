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

namespace Daycry\Auth\Authentication\Actions;

use CodeIgniter\Events\Events;
use CodeIgniter\Exceptions\RuntimeException;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RedirectResponse;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserIdentity;
use Daycry\Auth\Interfaces\ActionInterface;
use Daycry\Auth\Models\DeviceSessionModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Services\AuditLogger;
use Daycry\Auth\Traits\Viewable;
use Throwable;

/**
 * Base class for post-authentication actions (Email2FA, EmailActivator,
 * Totp2FA, Webauthn2FA, Sms2FA).
 *
 * Provides shared helpers so concrete actions only implement their
 * action-specific logic, including the "trust this device" hooks shared by
 * every 2FA action.
 */
abstract class AbstractAction implements ActionInterface
{
    use Viewable;

    /**
     * Cookie name carrying the trusted-device proof: the device-session UUID
     * encrypted (and authenticated) with `service('encrypter')`.
     */
    public const TRUSTED_DEVICE_COOKIE = 'auth_trusted_device';

    /**
     * Form field of the "trust this device" checkbox.
     */
    public const TRUST_DEVICE_FIELD = 'trust_device';

    /**
     * The identity type this action operates on.
     */
    protected string $type;

    /**
     * Returns the pending-login user from the session authenticator.
     *
     * @throws RuntimeException When no pending user exists.
     */
    protected function requirePendingUser(): User
    {
        /** @var Session $authenticator */
        $authenticator = auth('session')->getAuthenticator();

        $user = $authenticator->getPendingUser();

        if ($user === null) {
            throw new RuntimeException('Cannot get the pending login User.');
        }

        return $user;
    }

    /**
     * Returns the session authenticator instance.
     */
    protected function getSessionAuthenticator(): Session
    {
        /** @var Session */
        return auth('session')->getAuthenticator();
    }

    /**
     * Returns the UserIdentityModel instance.
     */
    protected function getIdentityModel(): UserIdentityModel
    {
        /** @var UserIdentityModel */
        return model(UserIdentityModel::class);
    }

    /**
     * Returns an identity for this action type for the given user.
     */
    protected function getIdentity(User $user): ?UserIdentity
    {
        return $this->getIdentityModel()->getIdentityByType($user, $this->type);
    }

    /**
     * Second-factor verification shared by the code-based 2FA actions.
     *
     * Applies the per-user brute-force lockout that guards password login,
     * runs $check, and on success clears the failure counter, removes the
     * pending marker and completes the login. On failure (or while locked
     * out) it re-renders $viewKey with an error flash.
     *
     * @param callable(User): bool        $check      Verifies the submitted factor
     * @param string                      $viewKey    `Auth::$views` key of the form
     * @param string                      $errorKey   Lang key flashed on a wrong factor
     * @param (callable(User): void)|null $afterLogin Runs after completeLogin()
     *
     * @return RedirectResponse|string
     */
    protected function verifySecondFactor(callable $check, string $viewKey, string $errorKey, ?callable $afterLogin = null)
    {
        $authenticator  = $this->getSessionAuthenticator();
        $user           = $this->requirePendingUser();
        $lockoutManager = $authenticator->getLockoutManager();

        // Without the lockout the second factor would be infinitely guessable
        // once the first factor has been passed.
        $lockoutResult = $lockoutManager->isLockedOut($user);

        if ($lockoutResult !== null) {
            session()->setFlashdata('error', $lockoutResult->reason());

            return $this->view($this->resolveView($viewKey));
        }

        if (! $check($user)) {
            // Counts like a password failure: the account locks once the
            // configured threshold is reached.
            $lockoutManager->recordFailedAttempt($user);

            Events::trigger('two-factor-failed', $user, $this->type);

            session()->setFlashdata('error', lang($errorKey));

            return $this->view($this->resolveView($viewKey));
        }

        $lockoutManager->resetOnSuccess($user);

        // Remove the pending marker and complete login
        $this->getIdentityModel()->deleteIdentitiesByType($user, $this->type);

        $authenticator->completeLogin($user);

        // Bind a successful factor proof to this session and account. A
        // password-only login never creates this proof.
        service('mfaPolicy')->markVerified($user);

        Events::trigger('two-factor-verified', $user, $this->type);

        if ($afterLogin !== null) {
            $afterLogin($user);
        }

        return redirect()->to(config('Auth')->loginRedirect());
    }

    /**
     * Inserts the pending-login marker that tells Session this action is
     * required, replacing any stale one.
     *
     * @param string $messageKey Lang key stored as the pending message
     *
     * @return string $secret, the value createIdentity() reports as active
     */
    protected function insertPendingMarker(User $user, string $name, string $secret, string $messageKey): string
    {
        $this->getIdentityModel()->insert([
            'user_id' => $user->id,
            'type'    => $this->type,
            'name'    => $name,
            'secret'  => $secret,
            'extra'   => lang($messageKey),
        ]);

        return $secret;
    }

    /**
     * Sends an action e-mail (2FA code, activation code) rendered from the
     * `Auth::$views` entry $viewKey. The view also receives `user`,
     * `ipAddress`, `userAgent` and `date`.
     *
     * @param array<string, mixed> $data Extra view data
     *
     * @throws RuntimeException When the e-mail cannot be sent.
     */
    protected function sendActionEmail(User $user, string $to, string $subject, string $viewKey, array $data = []): void
    {
        /** @var IncomingRequest $request */
        $request = service('request');

        $html = $this->view(
            $this->resolveView($viewKey),
            $data + [
                'user'      => $user,
                'ipAddress' => $request->getIPAddress(),
                'userAgent' => (string) $request->getUserAgent(),
                'date'      => Time::now()->toDateTimeString(),
            ],
            ['debug' => false],
        );

        if (service('emailDelivery')->send($to, $subject, $html) === false) {
            throw new RuntimeException('Cannot send email for user: ' . $user->email);
        }
    }

    /**
     * Whether the 2FA action identified by $type offers "trust this device":
     * `AuthSecurity::$trustedDeviceLifetime` > 0 and $type listed in
     * `AuthSecurity::$trustedDeviceActions`. Also used by the action views
     * to decide whether to render the checkbox.
     */
    public static function trustedDeviceOffered(string $type): bool
    {
        return (int) (setting('AuthSecurity.trustedDeviceLifetime') ?? 0) > 0
            && in_array($type, (array) (setting('AuthSecurity.trustedDeviceActions') ?? []), true);
    }

    /**
     * Number of whole days a newly trusted device stays trusted (for views).
     */
    public static function trustedDeviceDays(): int
    {
        return max(1, (int) ceil((int) (setting('AuthSecurity.trustedDeviceLifetime') ?? 0) / DAY));
    }

    /**
     * Whether this action honours trusted devices.
     */
    protected function supportsTrustedDevice(): bool
    {
        return static::trustedDeviceOffered($this->type);
    }

    /**
     * Trusted-device check: true when this action supports trust and the
     * request carries a valid trusted-device cookie that maps to an active
     * (not logged-out), still-trusted device session of $user. A cookie
     * issued to another account never matches.
     *
     * Skipping a challenge this way does not record an MFA proof
     * (`MfaPolicy::markVerified()`), so mandatory MFA still asks for one.
     */
    protected function isTrustedDevice(User $user): bool
    {
        if (! $this->supportsTrustedDevice() || $user->id === null) {
            return false;
        }

        $deviceUuid = $this->readTrustedCookie();

        if ($deviceUuid === null) {
            return false;
        }

        try {
            $session = $this->getDeviceSessionModel()->findTrustedByUuid($deviceUuid);

            return $session !== null && (int) $session->user_id === (int) $user->id;
        } catch (Throwable $e) {
            log_message('warning', 'Trusted-device check failed: {message}', [
                'message' => $e->getMessage(),
            ]);

            return false;
        }
    }

    /**
     * After a successful challenge: trusts the current device when the user
     * ticked the checkbox and this action supports trust.
     */
    protected function trustDeviceIfRequested(IncomingRequest $request, User $user): void
    {
        if ($this->supportsTrustedDevice() && (bool) $request->getPost(self::TRUST_DEVICE_FIELD)) {
            $this->markCurrentDeviceTrusted($user);
        }
    }

    /**
     * Marks the user's current device session as trusted for the configured
     * lifetime, sets the encrypted cookie carrying the device UUID, and
     * writes an audit-log entry. Must run after completeLogin() so the
     * current device session exists. No-op without device-session tracking.
     */
    protected function markCurrentDeviceTrusted(User $user): void
    {
        $lifetime = (int) (setting('AuthSecurity.trustedDeviceLifetime') ?? 0);

        if ($lifetime <= 0) {
            return;
        }

        $sessionId = session_id();

        if ($sessionId === '' || $sessionId === false) {
            return;
        }

        try {
            $deviceModel = $this->getDeviceSessionModel();
            $session     = $deviceModel->findBySessionId($sessionId);

            if ($session === null || empty($session->uuid) || (int) $session->user_id !== (int) $user->id) {
                return;
            }

            $deviceModel->markTrusted((string) $session->uuid, $lifetime);

            $this->writeTrustedCookie((string) $session->uuid, $lifetime);

            service('auditLogger')->record(AuditLogger::EVENT_TRUSTED_DEVICE_ADDED, (int) $user->id, [
                'device_uuid'   => (string) $session->uuid,
                'lifetime_secs' => $lifetime,
                'factor'        => $this->type,
            ]);
        } catch (Throwable $e) {
            log_message('warning', 'Trusted-device mark failed: {message}', [
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * Reads and authenticates the trusted-device cookie. Returns the device
     * UUID on success, null when absent, tampered or undecryptable.
     */
    protected function readTrustedCookie(): ?string
    {
        try {
            /** @var IncomingRequest $request */
            $request = service('request');
            $value   = $request->getCookie(self::TRUSTED_DEVICE_COOKIE);

            if (! is_string($value) || $value === '' || strlen($value) > 1024) {
                return null;
            }

            $payload = (string) service('encrypter')->decrypt(base64_decode($value, true) ?: '');

            return $payload === '' ? null : $payload;
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Encrypts the device UUID with CI4's encrypter and sets the cookie.
     */
    protected function writeTrustedCookie(string $deviceUuid, int $lifetimeSeconds): void
    {
        try {
            $encrypted = base64_encode((string) service('encrypter')->encrypt($deviceUuid));

            service('response')->setCookie([
                'name'     => self::TRUSTED_DEVICE_COOKIE,
                'value'    => $encrypted,
                'expire'   => $lifetimeSeconds,
                'httponly' => true,
                'samesite' => 'Lax',
                'secure'   => (bool) (setting('App.cookieSecure') ?? false),
            ]);
        } catch (Throwable $e) {
            log_message('warning', 'Trusted-device cookie write failed: {message}', [
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * Returns the DeviceSessionModel instance.
     */
    protected function getDeviceSessionModel(): DeviceSessionModel
    {
        /** @var DeviceSessionModel */
        return model(DeviceSessionModel::class);
    }

    /**
     * The view configured under `Auth::$views[$viewKey]`, or
     * {@see self::defaultView()} when the application's views array has no
     * such key (e.g. a key added by a newer release).
     */
    protected function resolveView(string $viewKey): string
    {
        $views = (array) setting('Auth.views');

        return (string) ($views[$viewKey] ?? $this->defaultView($viewKey));
    }

    /**
     * Fallback view for $viewKey; actions with bundled views override it.
     */
    protected function defaultView(string $viewKey): string
    {
        return $viewKey;
    }

    /**
     * Returns the string type of the action class.
     */
    public function getType(): string
    {
        return $this->type;
    }
}
