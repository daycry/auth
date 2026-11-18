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

namespace Daycry\Auth\Controllers\Concerns;

use CodeIgniter\Exceptions\PageNotFoundException;
use CodeIgniter\HTTP\RedirectResponse;
use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\MfaPolicyInterface;
use Daycry\Auth\Interfaces\SmsTwoFactorInterface;
use Daycry\Auth\Result;

/**
 * Self-service SMS phone enrolment for UserSecurityController (routes group
 * `sms`, registered only while `AuthSecurity::$smsTwoFactorEnabled` is true;
 * every action also 404s when it is false).
 *
 * Adding/replacing and removing a phone need re-authentication (current
 * password, or a recent interactive sign-in on a password-less account).
 * Responses never contain the full number, only its masked form.
 */
trait ManagesSmsPhone
{
    /**
     * Phone status, add/replace form and pending verification form.
     */
    public function smsPhoneView(): ResponseInterface|string
    {
        $sms  = $this->smsTwoFactor();
        $user = $this->requireSmsUser($sms);

        $data = $this->smsPhoneStatus($sms, $user);

        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'success'] + $data);
        }

        return $this->view(setting('Auth.views')['security_sms'] ?? '\Daycry\Auth\Views\security\sms_phone', $data);
    }

    /**
     * Adds or replaces the phone (pending until its code is confirmed).
     */
    public function smsPhoneAdd(): ResponseInterface
    {
        $sms  = $this->smsTwoFactor();
        $user = $this->requireSmsUser($sms);

        $denied = $this->reauthenticate($user);
        if ($denied instanceof RedirectResponse) {
            return $this->smsRespond(false, (string) session('error'), $sms, $user, 403, $denied);
        }

        $result = $sms->startEnrollment($user, (string) $this->request->getPost('phone'));

        return $this->smsResult($result, lang('AuthFactors.smsCodeSent'), $sms, $user);
    }

    /**
     * Confirms the pending phone with the texted code.
     */
    public function smsPhoneVerify(): ResponseInterface
    {
        $sms     = $this->smsTwoFactor();
        $user    = $this->requireSmsUser($sms);
        $lockout = $this->getSessionAuthenticator()->getLockoutManager();

        if (($locked = $lockout->isLockedOut($user)) !== null) {
            return $this->smsRespond(false, (string) $locked->reason(), $sms, $user, 429);
        }

        $result = $sms->confirmEnrollment($user, trim((string) $this->request->getPost('code')));

        if (! $result->isOK()) {
            $lockout->recordFailedAttempt($user);
        } else {
            $lockout->resetOnSuccess($user);
        }

        return $this->smsResult($result, lang('AuthFactors.smsPhoneVerified'), $sms, $user);
    }

    /**
     * Texts a new code to the pending phone (throttled).
     */
    public function smsPhoneResend(): ResponseInterface
    {
        $sms  = $this->smsTwoFactor();
        $user = $this->requireSmsUser($sms);

        return $this->smsResult($sms->resendEnrollmentCode($user), lang('AuthFactors.smsCodeSent'), $sms, $user);
    }

    /**
     * Removes the phone. Refused when it is the last factor mandatory MFA needs.
     */
    public function smsPhoneRemove(): ResponseInterface
    {
        $sms  = $this->smsTwoFactor();
        $user = $this->requireSmsUser($sms);

        $denied = $this->reauthenticate($user);
        if ($denied instanceof RedirectResponse) {
            return $this->smsRespond(false, (string) session('error'), $sms, $user, 403, $denied);
        }

        /** @var MfaPolicyInterface $policy */
        $policy = service('mfaPolicy');
        $other  = $user->hasTotpEnabled()
            || ((bool) (setting('AuthSecurity.webauthnEnabled') ?? false) && $user->hasWebAuthnCredentials());

        if ($sms->hasVerifiedPhone($user) && $policy->requires($user) && ! $other) {
            return $this->smsRespond(false, lang('Auth.mfaLastFactorRequired'), $sms, $user, 409);
        }

        $sms->removePhone($user);

        return $this->smsRespond(true, lang('AuthFactors.smsPhoneRemoved'), $sms, $user);
    }

    /**
     * The signed-in user; 404 while SMS 2FA is disabled.
     *
     * @throws PageNotFoundException
     */
    protected function requireSmsUser(SmsTwoFactorInterface $sms): User
    {
        $user = auth()->user();

        if (! $sms->isEnabled() || ! $user instanceof User) {
            throw PageNotFoundException::forPageNotFound();
        }

        return $user;
    }

    /**
     * Masked phone status for views and JSON.
     *
     * @return array{verifiedPhone: string|null, pendingPhone: string|null}
     */
    protected function smsPhoneStatus(SmsTwoFactorInterface $sms, User $user): array
    {
        $verified = $sms->verifiedPhone($user);
        $pending  = $sms->pendingPhone($user);

        return [
            'verifiedPhone' => $verified === null ? null : $sms->mask($verified),
            'pendingPhone'  => $pending === null ? null : $sms->mask($pending),
        ];
    }

    protected function smsResult(Result $result, string $successMessage, SmsTwoFactorInterface $sms, User $user): ResponseInterface
    {
        return $result->isOK()
            ? $this->smsRespond(true, $successMessage, $sms, $user)
            : $this->smsRespond(false, (string) $result->reason(), $sms, $user, 422);
    }

    /**
     * JSON (masked status) or a redirect to the phone page with a flash.
     */
    protected function smsRespond(bool $ok, string $message, SmsTwoFactorInterface $sms, User $user, int $status = 200, ?RedirectResponse $redirect = null): ResponseInterface
    {
        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse([
                'status'  => $ok ? 'success' : 'error',
                'message' => $message,
            ] + $this->smsPhoneStatus($sms, $user), $ok ? 200 : $status);
        }

        return ($redirect ?? redirect()->route('security-sms'))->with($ok ? 'message' : 'error', $message);
    }

    protected function smsTwoFactor(): SmsTwoFactorInterface
    {
        return service('smsTwoFactor');
    }
}
