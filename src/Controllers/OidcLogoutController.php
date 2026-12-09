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
use Daycry\Auth\Exceptions\JoseException;
use Throwable;

/**
 * OpenID Connect Back-Channel Logout 1.0 receiver:
 * `POST oauth/backchannel-logout/<provider>` with a `logout_token`.
 *
 * Called server-to-server by the provider, so it must be exempt from the
 * CSRF filter. The route group `oauth-backchannel` is registered only when a
 * provider enables `backchannelLogout`.
 */
class OidcLogoutController extends BaseAuthController
{
    /**
     * {@inheritDoc}
     */
    protected function getValidationRules(): array
    {
        return [];
    }

    /**
     * Validates the logout token and ends the sessions it designates.
     */
    public function backchannel(string $provider): ResponseInterface
    {
        $config = config('AuthOAuth')->providers[$provider] ?? null;
        if (! is_array($config) || empty($config['backchannelLogout'])) {
            return $this->reply(404, ['error' => 'not_found']);
        }

        $token = $this->request->getPost('logout_token');
        if (! is_string($token) || $token === '') {
            return $this->reply(400, ['error' => 'invalid_request']);
        }

        $manager = service('oidcLogoutManager');

        try {
            $claims = $manager->validateLogoutToken($provider, $token);
        } catch (JoseException $e) {
            log_message('notice', 'Rejected back-channel logout token for {provider}: {message}', ['provider' => $provider, 'message' => $e->getMessage()]);

            return $this->reply(400, ['error' => 'invalid_request']);
        }

        try {
            $manager->terminate($provider, $claims['sub'], $claims['sid']);
        } catch (Throwable $e) {
            log_message('error', 'Back-channel logout for {provider} failed: {message}', ['provider' => $provider, 'message' => $e->getMessage()]);

            // OIDC Back-Channel Logout §2.8: the logout itself failed.
            return $this->reply(501, ['error' => 'logout_failed']);
        }

        return $this->reply(200);
    }

    /**
     * Uncached response, JSON body for errors.
     *
     * @param array<string, string>|null $body
     */
    protected function reply(int $status, ?array $body = null): ResponseInterface
    {
        $response = $this->response->setStatusCode($status)
            ->setHeader('Cache-Control', 'no-store')
            ->setHeader('Pragma', 'no-cache');

        return $body === null ? $response->setBody('') : $response->setJSON($body);
    }
}
