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
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Interfaces\SsoManagerInterface;
use Daycry\Auth\Services\SsoManager;

/**
 * Enterprise SSO endpoints: e-mail discovery, SP-initiated start, the OIDC
 * callback, the SAML assertion consumer service (ACS) and SP metadata.
 *
 * Every action 404s unless `AuthOrganizations::$enabled` and `$ssoEnabled`
 * are true. The ACS (`POST sso/saml/{id}/acs`) is posted by the IdP from
 * another site and must be CSRF-exempt; the response is bound to the browser
 * session through `InResponseTo`, the session cookie being recovered by a
 * same-site re-post when the IdP's cross-site POST arrives without it.
 */
class SsoController extends BaseAuthController
{
    /**
     * Fallback templates for applications whose published Auth::$views predates them.
     */
    protected const DEFAULT_VIEWS = [
        'sso-login'       => '\Daycry\Auth\Views\sso_login',
        'sso-saml-bounce' => '\Daycry\Auth\Views\sso_saml_bounce',
    ];

    protected function getValidationRules(): array
    {
        return ['email' => ['label' => 'Auth.email', 'rules' => 'required|max_length[254]|valid_email']];
    }

    protected function manager(): SsoManagerInterface
    {
        return service('ssoManager');
    }

    /**
     * GET sso/login: the discovery form, or discovery itself with `?email=`.
     */
    public function loginView(): ResponseInterface
    {
        if (! $this->manager()->enabled()) {
            return $this->notFound();
        }
        if (is_string($this->request->getGet('email'))) {
            return $this->discover($this->request->getGet('email'));
        }
        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'ok', 'action' => url_to('sso-login-action')]);
        }

        return $this->response->setBody($this->view($this->viewName('sso-login')));
    }

    /**
     * POST sso/login {email}: redirects to the IdP of the address's domain.
     */
    public function login(): ResponseInterface
    {
        if (! $this->manager()->enabled()) {
            return $this->notFound();
        }

        return $this->discover((string) ($this->authInput('email') ?? ''));
    }

    /**
     * GET sso/{connection}: starts a sign-in with a known connection.
     */
    public function start(string $uuid): ResponseInterface
    {
        $connection = $this->connection($uuid);
        if (! $connection instanceof SsoConnection || ! $connection->enabled) {
            return $this->notFound();
        }

        try {
            $url = $this->manager()->begin($connection, null, $this->returnTo());
        } catch (SsoException $e) {
            return $this->failure($e);
        }

        return $this->toIdp($url);
    }

    /**
     * GET sso/oidc/{connection}/callback
     */
    public function oidcCallback(string $uuid): ResponseInterface
    {
        $connection = $this->connection($uuid);
        if (! $connection instanceof SsoConnection || $connection->protocol !== SsoConnection::PROTOCOL_OIDC) {
            return $this->notFound();
        }

        try {
            $result = $this->manager()->completeOidc($connection, (array) $this->request->getGet());
        } catch (SsoException $e) {
            return $this->failure($e);
        }

        return $this->signedIn($result['redirect']);
    }

    /**
     * POST sso/saml/{connection}/acs (CSRF-exempt).
     */
    public function samlAcs(string $uuid): ResponseInterface
    {
        $connection = $this->connection($uuid);
        if (! $connection instanceof SsoConnection || $connection->protocol !== SsoConnection::PROTOCOL_SAML) {
            return $this->notFound();
        }

        $samlResponse = $this->request->getPost('SAMLResponse');
        $relayState   = $this->request->getPost('RelayState');
        $relayState   = is_string($relayState) && strlen($relayState) <= 1024 ? $relayState : null;
        if (! is_string($samlResponse) || $samlResponse === '' || strlen($samlResponse) > 1048576) {
            return $this->failure(SsoException::failed('missing SAMLResponse'));
        }

        // The IdP's cross-site POST carries no SameSite=Lax session cookie:
        // re-post once from this site so the pending AuthnRequest is found.
        if (session(SsoManager::SESSION_FLOW) === null && $this->request->getPost('_sso_bounce') === null) {
            return $this->response
                ->setHeader('Cache-Control', 'no-store')
                ->setBody($this->view($this->viewName('sso-saml-bounce'), [
                    'action'       => url_to('sso-saml-acs', $uuid),
                    'samlResponse' => $samlResponse,
                    'relayState'   => $relayState,
                ]));
        }

        try {
            $result = $this->manager()->completeSaml($connection, $relayState);
        } catch (SsoException $e) {
            return $this->failure($e);
        }

        return $this->signedIn($result['redirect']);
    }

    /**
     * GET sso/saml/{connection}/metadata: SP metadata for the IdP administrator.
     */
    public function samlMetadata(string $uuid): ResponseInterface
    {
        $connection = $this->connection($uuid);
        if (! $connection instanceof SsoConnection || $connection->protocol !== SsoConnection::PROTOCOL_SAML) {
            return $this->notFound();
        }

        try {
            $xml = $this->manager()->metadata($connection);
        } catch (SsoException $e) {
            log_message('error', 'SAML metadata failed: {reason}', ['reason' => $e->reason]);

            return $this->notFound();
        }

        return $this->response->setContentType('application/samlmetadata+xml', 'utf-8')->setBody($xml);
    }

    /**
     * Discovery: the same response shape whether or not the domain has SSO.
     * No account lookup happens here.
     */
    protected function discover(string $email): ResponseInterface
    {
        if (! $this->validateRequest(['email' => $email], $this->getValidationRules())) {
            return $this->handleValidationError(url_to('sso-login'));
        }

        $connection = $this->manager()->connectionForEmail($email);
        if (! $connection instanceof SsoConnection) {
            if ($this->expectsJsonResponse()) {
                return $this->authJsonResponse(['status' => 'unavailable', 'message' => lang('AuthOrganizations.ssoUnavailable')]);
            }

            return redirect()->route('sso-login')->withInput()->with('message', lang('AuthOrganizations.ssoUnavailable'));
        }

        try {
            $url = $this->manager()->begin($connection, strtolower(trim($email)), $this->returnTo());
        } catch (SsoException $e) {
            return $this->failure($e);
        }

        return $this->toIdp($url);
    }

    protected function connection(string $uuid): ?SsoConnection
    {
        if (! $this->manager()->enabled()) {
            return null;
        }

        return service('ssoConnectionRepository')->findByUuid($uuid);
    }

    /**
     * A local path to return to after sign-in (`?return=/path`).
     */
    protected function returnTo(): ?string
    {
        $return = $this->request->getGet('return');

        return is_string($return) ? $return : null;
    }

    protected function toIdp(string $url): ResponseInterface
    {
        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'redirect', 'redirect' => $url]);
        }

        return redirect()->to($url);
    }

    /**
     * After auth('session')->login(): a pending post-login action (2FA) or
     * the local destination.
     */
    protected function signedIn(?string $redirect): ResponseInterface
    {
        if ($this->hasPostAuthAction()) {
            return $this->redirectToAuthAction();
        }

        $target = $redirect ?? config('Auth')->loginRedirect();
        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'success', 'authenticated' => true, 'redirect' => $target]);
        }

        return redirect()->to($target)->withCookies();
    }

    protected function failure(SsoException $e): ResponseInterface
    {
        log_message('notice', 'SSO sign-in refused: {reason}', ['reason' => $e->reason !== '' ? $e->reason : $e->getMessage()]);

        if ($this->expectsJsonResponse()) {
            return $this->authJsonResponse(['status' => 'error', 'message' => $e->getMessage()], 401);
        }

        return redirect()->route('sso-login')->with('error', $e->getMessage());
    }

    protected function notFound(): ResponseInterface
    {
        return $this->response->setStatusCode(404)->setJSON(['status' => 'error', 'error' => 'not_found']);
    }

    protected function viewName(string $key): string
    {
        $views = (array) (setting('Auth.views') ?? []);

        return (string) ($views[$key] ?? self::DEFAULT_VIEWS[$key]);
    }
}
