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
use Daycry\Auth\Authentication\Services\ImpersonationPolicy;

/**
 * Ends an administrator impersonation (`POST auth/impersonate/stop`).
 *
 * Starting one is an admin action: Admin\UsersController::impersonate().
 * Answers 404 while `AuthSecurity::$impersonation['enabled']` is false.
 */
class ImpersonationController extends BaseAuthController
{
    protected function getValidationRules(): array
    {
        return [];
    }

    /**
     * Restores the administrator and returns to the impersonated user's
     * admin page (route `admin-user-show`) when it exists.
     */
    public function stop(): ResponseInterface
    {
        if (! ImpersonationPolicy::config()['enabled']) {
            if ($this->expectsJsonResponse()) {
                return $this->authJsonResponse(['status' => 'error', 'message' => lang('AuthCompliance.impersonationDisabled')], 404);
            }

            return $this->response->setStatusCode(404)->setBody(lang('AuthCompliance.impersonationDisabled'));
        }

        $session = $this->getSessionAuthenticator();

        if (! $session->isImpersonating()) {
            return $this->handleFailure(config('Auth')->loginRedirect(), lang('AuthCompliance.impersonationNotActive'), false, 409);
        }

        $targetId = $session->getUser()?->id;

        $session->stopImpersonating();

        $redirect = $targetId !== null && route_to('admin-user-show', $targetId) !== false
            ? url_to('admin-user-show', $targetId)
            : config('Auth')->loginRedirect();

        return $this->handleSuccess($redirect, lang('AuthCompliance.impersonationStopped'));
    }
}
