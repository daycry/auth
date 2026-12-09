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
use Daycry\Auth\Interfaces\SmsTwoFactorInterface;

/**
 * SMS one-time-code second factor (`Auth::$actions['login'] = Sms2FA::class`).
 *
 * SMS is a "restricted" authenticator under NIST SP 800-63B (SIM swap,
 * number porting, interception): prefer TOTP or passkeys; offer SMS only as a
 * fallback. Inactive unless `AuthSecurity::$smsTwoFactorEnabled` is true and
 * the user has a verified phone; otherwise the login completes normally.
 *
 * Flow: show() (masked number + "send code") → handle() texts a code and
 * renders the form (also used to resend, throttled) → verify().
 */
class Sms2FA extends AbstractAction
{
    protected string $type = IdentityType::SMS_2FA->value;

    /**
     * Shows the masked phone and the "send code" button.
     */
    public function show(): string
    {
        $user = $this->requirePendingUser();

        return $this->view($this->resolveView('action_sms_2fa'), [
            'maskedPhone' => $this->maskedPhone($user),
        ]);
    }

    /**
     * Texts a code (throttled) and renders the code form.
     *
     * @return RedirectResponse|string
     */
    public function handle(IncomingRequest $request)
    {
        $user   = $this->requirePendingUser();
        $result = $this->sms()->sendLoginCode($user);

        if (! $result->isOK()) {
            session()->setFlashdata('error', $result->reason());
        }

        return $this->view($this->resolveView('action_sms_2fa_verify'), [
            'maskedPhone' => $this->maskedPhone($user),
        ]);
    }

    /**
     * Verifies the texted code (or a recovery code).
     *
     * @return RedirectResponse|string
     */
    public function verify(IncomingRequest $request)
    {
        $code = trim((string) $request->getPost('token'));

        return $this->verifySecondFactor(
            fn (User $user): bool => $this->sms()->isEnabled()
                && ($this->sms()->verifyLoginCode($user, $code) || ($code !== '' && $user->consumeBackupCode($code))),
            'action_sms_2fa_verify',
            'AuthFactors.smsInvalidCode',
            fn (User $user) => $this->trustDeviceIfRequested($request, $user),
        );
    }

    /**
     * Inserts the pending marker when SMS 2FA is enabled, the user has a
     * verified phone and the device is not trusted; '' (no challenge)
     * otherwise.
     */
    public function createIdentity(User $user): string
    {
        if (! $this->sms()->isEnabled() || ! $this->sms()->hasVerifiedPhone($user) || $this->isTrustedDevice($user)) {
            $this->getIdentityModel()->deleteIdentitiesByType($user, $this->type);

            return '';
        }

        // Replaces any previous challenge but keeps its send counters, so a
        // new login cannot reset the resend throttle or the hourly limit.
        $this->sms()->createLoginChallenge($user, lang('AuthFactors.smsNeedCode'));

        return 'sms';
    }

    /**
     * The masked verified phone of $user ('' when none).
     */
    protected function maskedPhone(User $user): string
    {
        $phone = $this->sms()->verifiedPhone($user);

        return $phone === null ? '' : $this->sms()->mask($phone);
    }

    protected function sms(): SmsTwoFactorInterface
    {
        return service('smsTwoFactor');
    }

    /**
     * Bundled views for applications whose `Auth::$views` lacks the SMS keys.
     */
    protected function defaultView(string $viewKey): string
    {
        return match ($viewKey) {
            'action_sms_2fa'        => 'Daycry\Auth\Views\sms_2fa_show',
            'action_sms_2fa_verify' => 'Daycry\Auth\Views\sms_2fa_verify',
            default                 => $viewKey,
        };
    }
}
