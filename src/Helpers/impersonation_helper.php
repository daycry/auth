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

use Daycry\Auth\Authentication\Authenticators\Session;

if (! function_exists('impersonation_banner')) {
    /**
     * Renders the "you are impersonating X" banner with the CSRF-protected
     * stop form, or an empty string when no impersonation is active. Put it
     * at the top of your layouts.
     *
     * The partial is the `impersonation_banner` key of Config\Auth::$views.
     */
    function impersonation_banner(): string
    {
        $auth = service('auth');

        if (! $auth->isImpersonating() || route_to('impersonate-stop') === false) {
            return '';
        }

        /** @var Session $session */
        $session = $auth->setAuthenticator('session')->getAuthenticator();
        $user    = $session->getUser();

        if ($user === null) {
            return '';
        }

        $views = setting('Auth.views');
        $view  = is_array($views) && isset($views['impersonation_banner'])
            ? (string) $views['impersonation_banner']
            : '\Daycry\Auth\Views\_impersonation_banner';

        return view($view, [
            'user'         => $user,
            'impersonator' => $session->getImpersonator(),
            'stopUrl'      => url_to('impersonate-stop'),
            'expiresAt'    => $session->impersonationExpiresAt(),
        ], ['saveData' => false]);
    }
}
