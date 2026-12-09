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

use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Consent\ConsentDocuments;
use stdClass;

/**
 * Consent review and re-acceptance page (`GET`/`POST account/consent`).
 *
 * Lists every configured document with its status. Submitting accepts the
 * ticked documents (current version) and withdraws unticked OPTIONAL ones;
 * required documents cannot be withdrawn here (account deletion is the way
 * out). Every method answers 404 while `Auth::$consentDocuments` is empty.
 */
class ConsentController extends BaseAuthController
{
    protected function getValidationRules(): array
    {
        return [];
    }

    /**
     * Shows the documents (HTML page or JSON status).
     */
    public function show(): ResponseInterface
    {
        if (! ConsentDocuments::enabled()) {
            return $this->notFound();
        }

        $user = $this->currentUser();
        if (! $user instanceof User) {
            return $this->handleFailure(config('Auth')->loginRoute(), lang('Auth.notLoggedIn'), false, 401);
        }

        $documents = $this->documentsFor($user);
        $pending   = $user->pendingRequiredConsents();

        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'success', 'documents' => $documents, 'pending' => $pending]);
        }

        return $this->response->setBody($this->view(setting('Auth.views')['consent'] ?? '\Daycry\Auth\Views\consent', [
            'documents'     => $documents,
            'pending'       => $pending,
            'impersonating' => $this->isImpersonatingSession(),
        ]));
    }

    /**
     * Accepts ticked documents and withdraws unticked optional ones.
     */
    public function update(): ResponseInterface
    {
        if (! ConsentDocuments::enabled()) {
            return $this->notFound();
        }

        $user = $this->currentUser();
        if (! $user instanceof User) {
            return $this->handleFailure(config('Auth')->loginRoute(), lang('Auth.notLoggedIn'), false, 401);
        }

        $submission = $this->authRequestData()['consent'] ?? [];
        $submission = $submission instanceof stdClass ? (array) $submission : $submission;
        $ticked     = ConsentDocuments::ticked($submission);

        foreach (ConsentDocuments::all() as $document => $definition) {
            if (in_array($document, $ticked, true)) {
                $user->acceptConsent($document);
            } elseif (! $definition['required']) {
                $user->withdrawConsent($document);
            }
        }

        $pending = $user->pendingRequiredConsents();

        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse([
                'status'    => $pending === [] ? 'success' : 'error',
                'documents' => $this->documentsFor($user),
                'pending'   => $pending,
            ], $pending === [] ? 200 : 422);
        }

        if ($pending !== []) {
            return redirect()->route('consent')->with('error', lang('AuthCompliance.consentStillPending'));
        }

        $intended = (string) (session()->getTempdata('consentIntendedUrl') ?? '');
        session()->removeTempdata('consentIntendedUrl');

        return redirect()->to($intended !== '' ? $intended : config('Auth')->loginRedirect())
            ->with('message', lang('AuthCompliance.consentSaved'));
    }

    /**
     * Documents with the user's status.
     *
     * @return array<string, array{version: string, required: bool, url: string|null, label: string, accepted: bool}>
     */
    protected function documentsFor(User $user): array
    {
        $documents = [];

        foreach (ConsentDocuments::all() as $id => $definition) {
            $documents[$id] = $definition + ['accepted' => $user->hasAcceptedCurrent($id)];
        }

        return $documents;
    }

    protected function currentUser(): ?User
    {
        $session = $this->getSessionAuthenticator();

        return $session->loggedIn() ? $session->getUser() : null;
    }

    /**
     * Whether an administrator is impersonating the signed-in user.
     */
    protected function isImpersonatingSession(): bool
    {
        return $this->getSessionAuthenticator()->isImpersonating();
    }

    /**
     * An administrator never accepts or withdraws documents for the user.
     */
    protected function refusedWhileImpersonating(string $method): bool
    {
        return $method === 'update';
    }

    protected function notFound(): ResponseInterface
    {
        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'error', 'message' => lang('AuthCompliance.featureDisabled')], 404);
        }

        return $this->response->setStatusCode(404)->setBody(lang('AuthCompliance.featureDisabled'));
    }
}
