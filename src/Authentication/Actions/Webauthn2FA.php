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
 * Optional WebAuthn passkey second factor. Mirrors Totp2FA:
 *   - User HAS ≥1 active passkey → assertion challenge shown before login completes.
 *   - User has none → silently skipped.
 *
 * Activate with `'login' => Webauthn2FA::class` in Auth::$actions. Mutually
 * exclusive with Totp2FA (only one login action is supported).
 */
class Webauthn2FA extends AbstractAction
{
    protected string $type = IdentityType::WEBAUTHN->value;

    public function show(): string
    {
        $this->requirePendingUser();

        return $this->view(setting('Auth.views')['webauthn_2fa_verify']);
    }

    /**
     * @return RedirectResponse|string
     */
    public function handle(IncomingRequest $request)
    {
        return redirect()->route('auth-action-show');
    }

    /**
     * @return RedirectResponse|string
     */
    public function verify(IncomingRequest $request)
    {
        $credential   = (string) $request->getPost('credential');
        $recoveryCode = (string) $request->getPost('recovery_code');

        return $this->verifySecondFactor(
            static fn (User $user): bool => $recoveryCode !== ''
                ? $user->consumeBackupCode($recoveryCode)
                : ($credential !== '' && service('webAuthnManager')->finishTwoFactor($user, $credential)),
            'webauthn_2fa_verify',
            'Auth.webauthnVerificationFailed',
            fn (User $user) => $this->trustDeviceIfRequested($request, $user),
        );
    }

    public function createIdentity(User $user): string
    {
        $identityModel = $this->getIdentityModel();
        $identityModel->deleteIdentitiesByType($user, $this->type);

        if (! $user->hasWebAuthnCredentials()) {
            return '';
        }

        // Trusted device (when 'webauthn' is in AuthSecurity::$trustedDeviceActions).
        if ($this->isTrustedDevice($user)) {
            return '';
        }

        return $this->insertPendingMarker($user, 'webauthn_pending', 'webauthn', 'Auth.needWebauthn');
    }
}
