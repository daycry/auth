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
use Daycry\Auth\Interfaces\OidcProviderInterface;

/**
 * "Connected apps": the applications a user granted access to through the
 * OpenID Connect provider, with revocation. Routes `oidc-apps` and
 * `oidc-apps-revoke` (`auth:session` filter); 404 while the provider is off.
 */
class OidcAppsController extends BaseAuthController
{
    protected function getValidationRules(): array
    {
        return [];
    }

    protected function refusedWhileImpersonating(string $method): bool
    {
        return $method === 'revoke';
    }

    protected function enabled(): bool
    {
        return (bool) (setting('AuthIdentityProvider.enabled') ?? false);
    }

    protected function provider(): OidcProviderInterface
    {
        return service('oidcProvider');
    }

    /**
     * GET account/security/apps
     */
    public function index(): ResponseInterface
    {
        $user = $this->signedInUser();
        if (! $this->enabled() || ! $user instanceof User) {
            return $this->response->setStatusCode(404)->setBody('');
        }

        return $this->response->setHeader('Cache-Control', 'no-store')->setBody($this->view(
            (string) (setting('Auth.views')['oidc_apps'] ?? '\Daycry\Auth\Views\oidc\apps'),
            ['apps' => $this->provider()->connectedApps($user)],
        ));
    }

    /**
     * POST account/security/apps/{clientId}/revoke — withdraws consent and
     * revokes every refresh token issued to that application.
     */
    public function revoke(string $clientId = ''): ResponseInterface
    {
        $user = $this->signedInUser();
        if (! $this->enabled() || ! $user instanceof User) {
            return $this->response->setStatusCode(404)->setBody('');
        }

        if (preg_match('/\A[A-Za-z0-9._-]{1,64}\z/', $clientId) !== 1 || ! $this->provider()->revokeConsent($user, $clientId)) {
            return redirect()->route('oidc-apps')->with('error', lang('AuthIdentityProvider.appNotFound'));
        }

        return redirect()->route('oidc-apps')->with('message', lang('AuthIdentityProvider.appRevoked'));
    }

    protected function signedInUser(): ?User
    {
        $auth = auth('session');

        return $auth->loggedIn() ? $auth->getUser() : null;
    }
}
