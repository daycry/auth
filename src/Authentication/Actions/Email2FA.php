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
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Entities\UserIdentity;
use Daycry\Auth\Libraries\Utils;

/**
 * Class Email2FA
 *
 * Sends an email to the user with a code to verify their account.
 */
class Email2FA extends AbstractAction
{
    protected string $type = Session::ID_TYPE_EMAIL_2FA;

    /**
     * Displays the "Hey we're going to send you a number to your email"
     * message to the user with a prompt to continue.
     */
    public function show(): string
    {
        $user = $this->requirePendingUser();

        $this->issueCode($user);

        return $this->view(setting('Auth.views')['action_email_2fa'], ['user' => $user]);
    }

    /**
     * Generates the random number, saves it as a temp identity
     * with the user, and fires off an email to the user with the code,
     * then displays the form to accept the 6 digits
     *
     * @return RedirectResponse|string
     */
    public function handle(IncomingRequest $request)
    {
        $email = $request->getPost('email');

        $user = $this->requirePendingUser();

        if (empty($email) || $email !== $user->email) {
            return redirect()->route('auth-action-show')->with('error', lang('Auth.invalidEmail'));
        }

        $identity = $this->getIdentity($user);

        if (! $identity instanceof UserIdentity) {
            return redirect()->route('auth-action-show')->with('error', lang('Auth.need2FA'));
        }

        // Send the user an email with the code
        $this->sendActionEmail(
            $user,
            $user->email,
            lang('Auth.email2FASubject'),
            'action_email_2fa_email',
            ['code' => $identity->secret],
        );

        return $this->view(setting('Auth.views')['action_email_2fa_verify']);
    }

    /**
     * Attempts to verify the code the user entered.
     *
     * @return RedirectResponse|string
     */
    public function verify(IncomingRequest $request)
    {
        $authenticator = $this->getSessionAuthenticator();

        $postedToken = $request->getPost('token');

        $user = $this->requirePendingUser();

        $identity = $this->getIdentity($user);

        // Token mismatch? Let them try again...
        if (! $identity instanceof UserIdentity || ! $authenticator->checkAction($identity, (string) $postedToken)) {
            session()->setFlashdata('error', lang('Auth.invalid2FAToken'));

            return $this->view(setting('Auth.views')['action_email_2fa_verify']);
        }

        // Trust-this-device: after checkAction() completed the login, so the
        // new device session exists.
        $this->trustDeviceIfRequested($request, $user);

        // Get our login redirect url
        return redirect()->to(config('Auth')->loginRedirect());
    }

    /**
     * Creates an identity for the action of the user.
     *
     * Returns '' (no challenge) when the login comes from a device the user
     * trusted and Email2FA is listed in `AuthSecurity::$trustedDeviceActions`.
     *
     * @return string secret
     */
    public function createIdentity(User $user): string
    {
        if ($this->isTrustedDevice($user)) {
            $this->getIdentityModel()->deleteIdentitiesByType($user, $this->type);

            return '';
        }

        return $this->issueCode($user);
    }

    /**
     * Replaces any previous code with a fresh 6-digit code identity.
     *
     * @return string secret
     */
    protected function issueCode(User $user): string
    {
        $identityModel = $this->getIdentityModel();

        // Delete any previous identities for action
        $identityModel->deleteIdentitiesByType($user, $this->type);

        return $identityModel->createCodeIdentity(
            $user,
            [
                'type'  => $this->type,
                'name'  => 'login',
                'extra' => lang('Auth.need2FA'),
            ],
            static fn (): string => Utils::generateNumericCode(),
        );
    }
}
