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

namespace Daycry\Auth\Controllers;

use CodeIgniter\Events\Events;
use CodeIgniter\Exceptions\LogicException;
use CodeIgniter\HTTP\RedirectResponse;
use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\ValidationException;
use Daycry\Auth\Interfaces\UserProviderInterface;
use Daycry\Auth\Interfaces\UserProvisioningInterface;
use Daycry\Auth\Libraries\Consent\ConsentDocuments;
use Daycry\Auth\Libraries\UserProvisioning;
use Daycry\Auth\Models\UserModel;
use Daycry\Auth\Validation\ValidationRules;
use stdClass;

/**
 * Class RegisterController
 *
 * Handles displaying registration form,
 * and handling actual registration flow.
 */
class RegisterController extends BaseAuthController
{
    // Bridges the existing void saveNewUser() hook to the persisted result.
    private ?User $savedUser = null;

    /**
     * Displays the registration form.
     */
    public function registerView(): ResponseInterface
    {
        // Check if already logged in
        if (($redirect = $this->redirectIfLoggedIn(config('Auth')->registerRedirect())) instanceof RedirectResponse) {
            return $redirect;
        }

        // Check if registration is allowed
        if (! setting('Auth.allowRegistration')) {
            // Redirect to login: redirecting back to the register page would loop.
            return $this->handleFailure(
                config('Auth')->loginRoute(),
                lang('Auth.registerDisabled'),
                true,
                403,
            );
        }

        // Check if there's a pending post-auth action
        if ($this->hasPostAuthAction()) {
            return $this->redirectToAuthAction();
        }

        $content = $this->view(setting('Auth.views')['register']);

        return $this->response->setBody($content);
    }

    /**
     * Attempts to register the user.
     */
    public function registerAction(): ResponseInterface
    {
        // Check if already logged in
        if (($redirect = $this->redirectIfLoggedIn(config('Auth')->registerRedirect())) instanceof RedirectResponse) {
            return $redirect;
        }

        // Check if registration is allowed
        if (! setting('Auth.allowRegistration')) {
            return $this->handleFailure(
                config('Auth')->loginRoute(),
                lang('Auth.registerDisabled'),
                true,
                403,
            );
        }

        // Validate input
        $rules    = $this->getValidationRules();
        $postData = $this->authInput();

        // Fire pre-register event before validation
        Events::trigger('pre-register', $postData);

        $valid         = $this->validateRequest($postData, $rules);
        $consentErrors = $this->consentErrors();

        if (! $valid && $consentErrors === []) {
            return $this->handleValidationError(config('Auth')->registerRoute());
        }

        if (! $valid || $consentErrors !== []) {
            return $this->registrationErrors(($valid ? [] : $this->validator->getErrors()) + $consentErrors);
        }

        // Save the user
        $users             = UserProvisioning::requireProvider($this->getUserProvider());
        $allowedPostFields = array_keys($rules);
        $user              = $this->getUserEntity();
        $user->fill($this->authInput($allowedPostFields));

        // Workaround for email only registration/login
        $user->username ??= null;

        $consents = $this->acceptedConsents();

        try {
            $user = $this->provisionRegistration($users, $user, $consents);
        } catch (ValidationException $e) {
            $errors = $e->errors();
            if ($errors === [] && $users instanceof UserModel) {
                $errors = $users->errors();
            }

            return $this->registrationErrors($errors === [] ? ['user' => lang('Auth.invalidUser')] : $errors);
        }

        // Consent rows were committed with the user: announce them now.
        foreach ($consents as $document => $version) {
            $user->consentAccepted($document, $version);
        }

        Events::trigger('register', $user);

        // Start authentication process
        $authenticator = $this->getSessionAuthenticator();
        $authenticator->startLogin($user);

        // Check for post-registration action
        $hasAction = $authenticator->startUpAction('register', $user);
        if ($hasAction) {
            return $this->redirectToAuthAction();
        }

        // Set the user active and complete login
        $user->activate();
        $authenticator->completeLogin($user);

        if ($this->expectsJsonResponse()) {
            if (($pending = $this->pendingMfaResponse()) !== null) {
                return $pending;
            }

            return $this->authJsonResponse(['status' => 'success', 'authenticated' => true, 'redirect' => config('Auth')->registerRedirect(), 'message' => lang('Auth.registerSuccess')], 201);
        }

        return $this->handleSuccess(config('Auth')->registerRedirect(), lang('Auth.registerSuccess'));
    }

    /**
     * Saves the account and accepted consents in the same transaction.
     *
     * @param array<string, string> $consents document => version
     *
     * @throws ValidationException
     */
    protected function provisionRegistration(UserProvisioningInterface $users, User $user, array $consents): User
    {
        return UserProvisioning::transaction(function () use ($users, $user, $consents): User {
            if (! $users instanceof UserModel) {
                $created = $users->createUser($user);
                $this->recordConsents($created, $consents);

                return $created;
            }

            try {
                $this->saveNewUser($users, $user, $consents);
                if ($this->savedUser !== null) {
                    return $this->savedUser;
                }
            } finally {
                $this->savedUser = null;
            }

            // An existing override may save the row without calling parent.
            $created = $users->findById($users->getInsertID()) ?? throw new LogicException('The registered account could not be read back.');
            $users->addToDefaultGroup($created);

            return $created;
        });
    }

    /**
     * @param array<string, string> $consents document => version
     *
     * Legacy hook for model-based providers. For new overrides, use
     * provisionRegistration() to support any provisioning provider.
     */
    protected function saveNewUser(UserModel $users, User $user, array $consents): void
    {
        $this->savedUser = $users->createUser($user);
        $this->recordConsents($this->savedUser, $consents);
    }

    /**
     * @param array<string, string> $consents document => version
     */
    private function recordConsents(User $user, array $consents): void
    {
        if ($consents === []) {
            return;
        }

        $userAgent = (string) $this->request->getUserAgent();

        foreach ($consents as $document => $version) {
            service('consentRepository')->record($user->id, $document, $version, $this->request->getIPAddress(), $userAgent === '' ? null : $userAgent);
        }
    }

    /**
     * The `consent[<document>]` part of the submission (form or JSON).
     */
    protected function consentSubmission(): mixed
    {
        $consent = $this->authRequestData()['consent'] ?? null;

        return $consent instanceof stdClass ? (array) $consent : $consent;
    }

    /**
     * One validation error per required consent document left unticked.
     *
     * @return array<string, string>
     */
    protected function consentErrors(): array
    {
        $errors = [];

        foreach (ConsentDocuments::missingRequired($this->consentSubmission()) as $document) {
            $errors['consent.' . $document] = lang('AuthCompliance.consentRequired', [ConsentDocuments::get($document)['label'] ?? $document]);
        }

        return $errors;
    }

    /**
     * Ticked documents with the version to record.
     *
     * @return array<string, string> document => version
     */
    protected function acceptedConsents(): array
    {
        $accepted = [];

        foreach (ConsentDocuments::ticked($this->consentSubmission()) as $document) {
            $accepted[$document] = ConsentDocuments::get($document)['version'] ?? '';
        }

        return array_filter($accepted, static fn (string $version): bool => $version !== '');
    }

    /**
     * Validation-style failure carrying field and consent errors.
     *
     * @param array<string, string> $errors
     */
    protected function registrationErrors(array $errors): ResponseInterface
    {
        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'error', 'errors' => $errors], 422);
        }

        return redirect()->to(config('Auth')->registerRoute())->withInput()->with('errors', $errors);
    }

    /**
     * Returns the User provider
     */
    protected function getUserProvider(): UserProviderInterface
    {
        $class = setting('Auth.userProvider');

        return is_string($class) && is_a($class, UserModel::class, true) ? model($class) : auth()->getProvider();
    }

    /**
     * Returns the Entity class that should be used
     */
    protected function getUserEntity(): User
    {
        return UserProvisioning::requireProvider($this->getUserProvider())->createUserEntity();
    }

    /**
     * Returns the rules that should be used for validation.
     *
     * @return         array<string, array<string, list<string>|string>>
     * @phpstan-return array<string, array<string, string|list<string>>>
     */
    protected function getValidationRules(): array
    {
        $rules = new ValidationRules();

        return $rules->getRegistrationRules();
    }
}
