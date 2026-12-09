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

namespace Daycry\Auth\Authentication\Services;

use Closure;
use Daycry\Auth\Authentication\Passwords;
use Daycry\Auth\Authentication\Passwords\PwnedValidator;
use Daycry\Auth\Config\AuthSecurity;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\LdapAuthenticatorInterface;
use Daycry\Auth\Interfaces\UserProviderInterface;
use Daycry\Auth\Result;
use Throwable;

/**
 * Evaluates sign-in credentials and updates the account password or lockout.
 */
final class AccountCredentialVerifier
{
    public function __construct(private readonly UserLockoutManager $lockoutManager)
    {
    }

    /**
     * @param array<string, mixed>                                         $credentials
     * @param (Closure(array<string, mixed>, string, ?User): ?Result)|null $checkLdap
     * @param (Closure(?string): ?Result)|null                             $enforceSso
     * @param (Closure(User, string): void)|null                           $recheckPassword
     */
    public function verify(
        UserProviderInterface $provider,
        array $credentials,
        ?Closure $checkLdap = null,
        ?Closure $enforceSso = null,
        ?Closure $recheckPassword = null,
    ): Result {
        $givenPassword = $credentials['password'] ?? null;
        if (! is_string($givenPassword) || $givenPassword === '' || $givenPassword === '0' || count($credentials) < 2) {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.badAttempt'),
            ]);
        }

        unset($credentials['password']);
        $checkLdap ??= $this->checkLdapCredentials(...);
        $enforceSso ??= $this->ssoEnforcement(...);
        $recheckPassword ??= $this->maybeRecheckPwnedOnLogin(...);

        // Enterprise SSO enforcement by e-mail domain, before any account
        // lookup (the answer depends on the domain only: no enumeration).
        $ssoRequired = $enforceSso(isset($credentials['email']) ? (string) $credentials['email'] : null);
        if ($ssoRequired instanceof Result) {
            return $ssoRequired;
        }

        // Find the existing user
        $user = $provider->findByCredentials($credentials);

        // LDAP / Active Directory accounts are verified by the directory.
        $ldapResult = $checkLdap($credentials, $givenPassword, $user);
        if ($ldapResult instanceof Result) {
            $ldapUser = $ldapResult->extraInfo();
            if ($ldapResult->isOK() && $ldapUser instanceof User) {
                return $enforceSso($ldapUser->getEmail()) ?? $ldapResult;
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

        $hash = $user->getPasswordHash();
        if ($hash === null || ! $passwords->verify($givenPassword, $hash)) {
            $this->lockoutManager->recordFailedAttempt($user);

            return new Result([
                'success' => false,
                'reason'  => lang('Auth.invalidPassword'),
            ]);
        }

        // Username sign-in: the e-mail is known only now. Checked after the
        // password so the refusal cannot be used to probe usernames.
        if (! isset($credentials['email'])) {
            $ssoRequired = $enforceSso($user->getEmail());
            if ($ssoRequired instanceof Result) {
                return $ssoRequired;
            }
        }

        // Check to see if the password needs to be rehashed.
        // This would be due to the hash algorithm or hash
        // cost changing since the last time that a user
        // logged in.
        if ($passwords->needsRehash($hash)) {
            $user->password_hash = $passwords->hash($givenPassword);
            $provider->save($user);
        }

        // Optional HIBP recheck on login: if the user's *current* password is
        // present in a known breach corpus, force a reset on next request.
        // Opt-in to avoid blocking login when HIBP is slow / unreachable.
        $recheckPassword($user, $givenPassword);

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
    public function checkLdapCredentials(array $credentials, string $password, ?User $user): ?Result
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
    public function ssoEnforcement(?string $email): ?Result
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
    public function maybeRecheckPwnedOnLogin(User $user, string $givenPassword): void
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
}
