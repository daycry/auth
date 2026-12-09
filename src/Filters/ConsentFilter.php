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

namespace Daycry\Auth\Filters;

use CodeIgniter\Filters\FilterInterface;
use CodeIgniter\HTTP\IncomingRequest;
use CodeIgniter\HTTP\RequestInterface;
use CodeIgniter\HTTP\ResponseInterface;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Libraries\Consent\ConsentDocuments;

/**
 * Sends a signed-in user whose required consent is missing or outdated
 * (document version changed) to the re-acceptance page `account/consent`.
 *
 * Apply after an authentication filter: `['filter' => ['auth:session', 'consent']]`.
 * Anonymous requests, the consent page itself, logout and administrator
 * impersonation sessions pass through. Nothing happens while
 * `Auth::$consentDocuments` is empty.
 *
 * JSON clients receive `403` with `code: consent_required` and the list of
 * `pending` documents.
 */
class ConsentFilter implements FilterInterface
{
    /**
     * @param list<string>|null $arguments
     */
    public function before(RequestInterface $request, $arguments = null): ?ResponseInterface
    {
        if (! $request instanceof IncomingRequest || ! ConsentDocuments::enabled()) {
            return null;
        }

        /** @var Session $session */
        $session = auth('session')->getAuthenticator();
        $user    = $session->loggedIn() ? $session->getUser() : null;

        if ($user === null || $session->isImpersonating() || $this->isExempt($request)) {
            return null;
        }

        $pending = $user->pendingRequiredConsents();

        if ($pending === []) {
            return null;
        }

        if ($this->expectsJson($request)) {
            return service('response')->setStatusCode(403)
                ->setHeader('Cache-Control', 'no-store')
                ->setJSON([
                    'status'   => 'error',
                    'code'     => 'consent_required',
                    'message'  => lang('AuthCompliance.consentPending'),
                    'pending'  => $pending,
                    'redirect' => url_to('consent'),
                ]);
        }

        if (strtoupper($request->getMethod()) === 'GET') {
            $query = $request->getUri()->getQuery();
            session()->setTempdata('consentIntendedUrl', site_url($request->getPath()) . ($query === '' ? '' : '?' . $query), 300);
        }

        return redirect()->route('consent')->with('error', lang('AuthCompliance.consentPending'));
    }

    /**
     * The consent page and logout must stay reachable.
     */
    protected function isExempt(IncomingRequest $request): bool
    {
        $path = trim($request->getPath(), '/');

        foreach (['consent', 'logout'] as $name) {
            $route = route_to($name);
            if ($route !== false && $path === trim((string) parse_url(site_url($route), PHP_URL_PATH), '/')) {
                return true;
            }
            if ($route !== false && $path === trim($route, '/')) {
                return true;
            }
        }

        return false;
    }

    protected function expectsJson(IncomingRequest $request): bool
    {
        return $request->is('json')
            || $request->isAJAX()
            || str_contains(strtolower($request->getHeaderLine('Accept')), 'application/json');
    }

    /**
     * @param list<string>|null $arguments
     */
    public function after(RequestInterface $request, ResponseInterface $response, $arguments = null): ?ResponseInterface
    {
        return null;
    }
}
