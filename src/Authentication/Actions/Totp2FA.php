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

use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RedirectResponse;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Enums\IdentityType;

/**
 * Class Totp2FA
 *
 * Optional TOTP (RFC 6238 / Google Authenticator) second-factor authentication.
 *
 * Behaviour when set as `'login' => Totp2FA::class` in Auth::$actions:
 *   - User HAS TOTP configured → code entry form is shown before completing login.
 *   - User has NO TOTP configured → action is silently skipped, login proceeds normally.
 *
 * Users enable/disable TOTP from their account security settings via
 * UserSecurityController (totpSetup / totpDisable).
 */
class Totp2FA extends AbstractAction
{
    /**
     * Identity type for the pending-login marker.
     */
    protected string $type = IdentityType::TOTP->value;

    /**
     * Displays the TOTP code entry form.
     */
    public function show(): string
    {
        $this->requirePendingUser();

        return $this->view(setting('Auth.views')['action_totp_2fa_verify']);
    }

    /**
     * Not used for TOTP — verification happens entirely in verify().
     *
     * @return RedirectResponse|string
     */
    public function handle(IncomingRequest $request)
    {
        return redirect()->route('auth-action-show');
    }

    /**
     * Verifies the TOTP code submitted by the user.
     *
     * @return RedirectResponse|string
     */
    public function verify(IncomingRequest $request)
    {
        $code = (string) $request->getPost('token');

        return $this->verifySecondFactor(
            fn (User $user): bool => $this->verifyCodeForUser($user, $code),
            'action_totp_2fa_verify',
            'Auth.invalidTotpToken',
            // Trust-this-device: only honoured *after* completeLogin() so a
            // fresh device session UUID is available.
            fn (User $user) => $this->trustDeviceIfRequested($request, $user),
        );
    }

    /**
     * Creates the pending marker so Session knows TOTP verification is required.
     *
     * If the user has no confirmed TOTP secret the method returns early without
     * inserting a marker. Session::setAuthAction() will find nothing and
     * hasAction() will return false, so the login completes normally.
     *
     * @return string 'totp' when action is active, '' when skipped.
     */
    public function createIdentity(User $user): string
    {
        $identityModel = $this->getIdentityModel();

        // Remove any stale marker from a previous attempt
        $identityModel->deleteIdentitiesByType($user, $this->type);

        // Only activate the action for users who have confirmed TOTP
        if (! $user->hasTotpEnabled()) {
            return '';
        }

        // Trust-this-device fast path: if the user is logging in from a
        // device they previously marked as trusted (and the trust window
        // has not expired), skip the 2FA challenge.
        if ($this->isTrustedDevice($user)) {
            return '';
        }

        return $this->insertPendingMarker($user, 'totp_pending', 'totp', 'Auth.needTotp');
    }

    /**
     * Verifies the TOTP code against the user's permanent secret.
     *
     * If the TOTP code does not match, falls back to backup codes — this
     * lets users authenticate when their authenticator app is unavailable
     * (lost phone, replaced device). A consumed backup code is marked
     * as used and cannot be reused.
     */
    private function verifyCodeForUser(User $user, string $code): bool
    {
        // verifyTotpCode() enforces single-use (anti-replay) of the time-step.
        if ($user->verifyTotpCode($code)) {
            return true;
        }

        // Backup-code fallback: hex strings are visually distinct from the
        // 6-digit TOTP, so accidental collisions are extremely unlikely.
        return $user->consumeBackupCode($code);
    }
}
