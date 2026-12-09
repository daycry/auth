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
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\OidcException;
use Daycry\Auth\Interfaces\MfaPolicyInterface;
use Daycry\Auth\Interfaces\OidcProviderInterface;

/**
 * OpenID Connect provider endpoints (route group `oidc`).
 *
 * Every endpoint answers 404 while `AuthIdentityProvider::$enabled` is false
 * (defense in depth on top of `Auth::routes()` not registering the group).
 * `token`, `revoke` and `userinfo` are machine-to-machine endpoints and must
 * be exempt from CSRF; the consent and logout confirmation forms are browser
 * POSTs and keep CSRF protection.
 */
class OidcController extends BaseAuthController
{
    /**
     * Session key holding pending authorization requests (opaque id => entry).
     */
    public const REQUESTS_KEY = 'oidc_authorization_requests';

    /**
     * Session key holding a logout awaiting the user's confirmation.
     */
    public const LOGOUT_KEY = 'oidc_logout_request';

    /**
     * Pending authorization requests kept per session (oldest dropped first).
     */
    protected const MAX_PENDING_REQUESTS = 5;

    /**
     * Only the account owner can authorize a relying party.
     */
    protected function refusedWhileImpersonating(string $method): bool
    {
        return in_array($method, ['authorize', 'resume', 'consent'], true);
    }

    protected function getValidationRules(): array
    {
        return [];
    }

    /**
     * Whether the provider is enabled (`AuthIdentityProvider::$enabled`).
     */
    protected function enabled(): bool
    {
        return (bool) (setting('AuthIdentityProvider.enabled') ?? false);
    }

    /**
     * The protocol implementation (`service('oidcProvider')`).
     */
    protected function provider(): OidcProviderInterface
    {
        return service('oidcProvider');
    }

    // ------------------------------------------------------------------
    // Metadata
    // ------------------------------------------------------------------

    /**
     * GET /.well-known/openid-configuration
     */
    public function discovery(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        try {
            $document = $this->provider()->discovery();
        } catch (OidcException $e) {
            return $this->jsonError($e);
        }

        return $this->response->setHeader('Cache-Control', 'public, max-age=3600')->setJSON($document);
    }

    /**
     * GET oauth2/jwks — public keys only.
     */
    public function jwks(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        try {
            $jwks = $this->provider()->jwks();
        } catch (OidcException $e) {
            return $this->jsonError($e);
        }

        return $this->response->setHeader('Cache-Control', 'public, max-age=3600')
            ->setContentType('application/jwk-set+json')
            ->setBody(json_encode($jwks, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
    }

    // ------------------------------------------------------------------
    // Authorization endpoint
    // ------------------------------------------------------------------

    /**
     * GET oauth2/authorize — validates the request, stores it server-side
     * under an opaque id and continues the flow.
     */
    public function authorize(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        if ($this->hasDuplicateParameters($this->request->getUri()->getQuery())) {
            return $this->errorPage('invalid_request', lang('AuthIdentityProvider.invalidRequest'));
        }

        try {
            $request = $this->provider()->validateAuthorizationRequest($this->request->getGet());
        } catch (OidcException $e) {
            return $this->authorizationError($e);
        }

        return $this->continueAuthorization($this->storeRequest($request));
    }

    /**
     * GET oauth2/authorize/resume/{id} — return point after sign-in or MFA.
     * Only the opaque id comes from the URL; the request is read server-side.
     */
    public function resume(string $id = ''): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        return $this->continueAuthorization($id);
    }

    /**
     * POST oauth2/authorize/consent — the user's consent decision (CSRF).
     */
    public function consent(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        $id    = (string) ($this->request->getPost('request_id') ?? '');
        $entry = $this->loadRequest($id);
        $user  = $this->currentUser();

        if ($entry === null || ! $user instanceof User || ! isset($entry['consent_user'])
                            || ! hash_equals((string) $entry['consent_user'], (string) $user->id)) {
            return $this->errorPage('invalid_request', lang('AuthIdentityProvider.requestExpired'));
        }

        if ($this->request->getPost('decision') !== 'allow') {
            $this->forgetRequest($id);

            return $this->redirectError($entry['request'], 'access_denied', 'The user denied the request.');
        }

        return $this->continueAuthorization($id, true);
    }

    /**
     * Drives a stored authorization request: sign-in, freshness (prompt=login,
     * max_age), MFA policy, consent, then the code.
     */
    protected function continueAuthorization(string $id, bool $consentGiven = false): ResponseInterface
    {
        $entry = $this->loadRequest($id);
        if ($entry === null) {
            return $this->errorPage('invalid_request', lang('AuthIdentityProvider.requestExpired'));
        }

        /** @var array<string, mixed> $request */
        $request = $entry['request'];
        $prompt  = (array) $request['prompt'];
        $silent  = in_array('none', $prompt, true);
        $client  = $this->provider()->findClient((string) $request['client_id']);
        if (! $client instanceof OidcClient) {
            $this->forgetRequest($id);

            return $this->errorPage('invalid_client', lang('AuthIdentityProvider.unknownClient'));
        }

        $auth = auth('session');
        $user = $this->currentUser();

        if (! $user instanceof User) {
            if ($silent) {
                $this->forgetRequest($id);

                return $this->redirectError($request, 'login_required', 'The user is not signed in.');
            }

            return $this->sendToLogin($id, $entry, $auth->isPending());
        }

        if ($user->isBanned()) {
            $this->forgetRequest($id);
            $auth->logout();

            return $this->redirectError($request, 'access_denied', 'The user may not sign in.');
        }

        $authTime = (int) session(Session::AUTHENTICATED_AT_KEY);
        if ($authTime <= 0 || $authTime > time()) {
            $authTime = 0;
        }
        if (! $this->isFreshEnough($entry, $authTime)) {
            if ($silent) {
                $this->forgetRequest($id);

                return $this->redirectError($request, 'login_required', 'The user must sign in again.');
            }

            return $this->restartLogin($id, $entry);
        }

        /** @var MfaPolicyInterface $policy */
        $policy = service('mfaPolicy');
        if ($policy->requires($user)) {
            if ($policy->enrollmentRequired($user)) {
                $this->forgetRequest($id);
                if ($silent) {
                    return $this->redirectError($request, 'interaction_required', 'Multi-factor enrollment is required.');
                }

                return redirect()->route('security')->with('error', lang('Auth.mfaEnrollmentRequired'));
            }
            if ($policy->hasFactor($user) && ! $policy->verified($user)) {
                if ($silent) {
                    $this->forgetRequest($id);

                    return $this->redirectError($request, 'interaction_required', 'Multi-factor verification is required.');
                }
                session()->setTempdata('passwordConfirmIntendedUrl', $this->resumeUrl($id), $this->requestLifetime());

                return redirect()->route('password-confirm-show')->with('error', lang('Auth.mfaVerificationRequired'));
            }
        }

        $scopes = array_values((array) $request['scopes']);
        if ($consentGiven) {
            $this->provider()->grantConsent($user, $client, $scopes);
        } elseif ($this->provider()->needsConsent($user, $client, $scopes, in_array('consent', $prompt, true))) {
            if ($silent) {
                $this->forgetRequest($id);

                return $this->redirectError($request, 'consent_required', 'The user has not granted consent.');
            }

            $entry['consent_user'] = (string) $user->id;
            $this->putRequest($id, $entry);

            return $this->response->setHeader('Cache-Control', 'no-store')->setBody($this->view($this->viewName('oidc_consent', 'consent'), [
                'requestId' => $id,
                'client'    => $client,
                'scopes'    => $scopes,
                'user'      => $user,
            ]));
        }

        try {
            $code = $this->provider()->issueAuthorizationCode($request, $user, $authTime > 0 ? $authTime : null, $this->authenticationMethods($user));
        } catch (OidcException $e) {
            $this->forgetRequest($id);

            return $this->errorPage($e->getError(), lang('AuthIdentityProvider.unknownClient'));
        }
        $this->forgetRequest($id);

        return $this->redirectToClient($this->provider()->authorizationResponseUri((string) $request['redirect_uri'], [
            'code'  => $code,
            'state' => $request['state'],
        ]));
    }

    /**
     * prompt=login demands a sign-in during this request; max_age bounds the
     * age of the last interactive sign-in (OIDC Core §3.1.2.1).
     *
     * @param array<string, mixed> $entry
     */
    protected function isFreshEnough(array $entry, int $authTime): bool
    {
        $request   = $entry['request'];
        $threshold = isset($entry['login_after']) ? (int) $entry['login_after'] : null;

        if (in_array('login', (array) $request['prompt'], true) && $threshold === null) {
            return false;
        }
        if ($threshold !== null && $authTime < $threshold) {
            return false;
        }

        $maxAge = $request['max_age'];
        if ($maxAge !== null) {
            if ($authTime <= 0) {
                return false;
            }
            // A sign-in completed for this very request always satisfies it,
            // so max_age=0 cannot loop.
            if (time() - $authTime > (int) $maxAge && ($threshold === null || $authTime < $threshold)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Authentication Method References for the current session (RFC 8176).
     * Only facts the session records are claimed: `mfa` once a second factor
     * was verified. Override to report more (e.g. `pwd`, `hwk`).
     *
     * @return list<string>
     */
    protected function authenticationMethods(User $user): array
    {
        /** @var MfaPolicyInterface $policy */
        $policy = service('mfaPolicy');

        return $policy->verified($user) ? ['mfa'] : [];
    }

    /**
     * Sends the user to sign in (or finish a pending action), then back here.
     *
     * @param array<string, mixed> $entry
     */
    protected function sendToLogin(string $id, array $entry, bool $pendingAction = false): ResponseInterface
    {
        session()->setTempdata('beforeLoginUrl', $this->resumeUrl($id), $this->requestLifetime());

        if ($pendingAction) {
            return redirect()->route('auth-action-show');
        }

        $hint = $entry['request']['login_hint'] ?? null;
        if (is_string($hint) && filter_var($hint, FILTER_VALIDATE_EMAIL) !== false) {
            session()->setFlashdata('_ci_old_input', ['get' => [], 'post' => ['email' => $hint]]);
        }

        return redirect()->to(config('Auth')->loginRoute());
    }

    /**
     * Signs the user out (keeping this request) to force a new sign-in.
     *
     * @param array<string, mixed> $entry
     */
    protected function restartLogin(string $id, array $entry): ResponseInterface
    {
        $entry['login_after'] = time();

        auth('session')->logout();
        $this->putRequest($id, $entry);

        return $this->sendToLogin($id, $entry);
    }

    /**
     * Reports an authorization error: to the redirect URI when it is trusted,
     * otherwise on an error page.
     */
    protected function authorizationError(OidcException $e): ResponseInterface
    {
        $redirect = $e->getRedirectUri();
        if ($redirect === null) {
            $message = match ($e->getError()) {
                'invalid_client' => lang('AuthIdentityProvider.unknownClient'),
                'server_error'   => lang('AuthIdentityProvider.serverError'),
                default          => lang('AuthIdentityProvider.invalidRedirectUri'),
            };
            if ($e->getError() === 'server_error') {
                log_message('critical', 'OpenID Connect provider misconfigured: {message}', ['message' => $e->getMessage()]);
            }

            return $this->errorPage($e->getError(), $message, $e->getStatus());
        }

        return $this->redirectToClient($this->provider()->authorizationResponseUri($redirect, [
            'error'             => $e->getError(),
            'error_description' => $e->getMessage(),
            'state'             => $e->getState(),
        ]));
    }

    /**
     * Redirects an error for a stored (already validated) request.
     *
     * @param array<string, mixed> $request
     */
    protected function redirectError(array $request, string $error, string $description): ResponseInterface
    {
        return $this->redirectToClient($this->provider()->authorizationResponseUri((string) $request['redirect_uri'], [
            'error'             => $error,
            'error_description' => $description,
            'state'             => $request['state'],
        ]));
    }

    // ------------------------------------------------------------------
    // Token, userinfo and revocation (machine-to-machine, CSRF-exempt)
    // ------------------------------------------------------------------

    /**
     * POST oauth2/token
     */
    public function token(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }
        if ($this->hasDuplicateParameters((string) $this->request->getBody())) {
            return $this->jsonError(new OidcException('invalid_request', 'Repeated parameters.', 400, false));
        }

        try {
            $tokens = $this->provider()->token($this->request->getPost(), $this->authorizationHeader());
        } catch (OidcException $e) {
            return $this->jsonError($e);
        }

        return $this->response->setHeader('Cache-Control', 'no-store')
            ->setHeader('Pragma', 'no-cache')
            ->setJSON($tokens);
    }

    /**
     * GET|POST oauth2/userinfo — Bearer access token issued by this provider.
     */
    public function userinfo(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        $token = $this->bearerToken();
        if ($token === null) {
            return $this->response->setStatusCode(401)
                ->setHeader('WWW-Authenticate', 'Bearer')
                ->setHeader('Cache-Control', 'no-store')
                ->setJSON(['error' => 'invalid_request', 'error_description' => 'Missing access token.']);
        }

        try {
            $claims = $this->provider()->userInfo($token);
        } catch (OidcException $e) {
            // Not counted as an invalid attempt: relying parties routinely
            // present expired tokens, which must not get their server blocked.
            return $this->response->setStatusCode($e->getStatus())
                ->setHeader('WWW-Authenticate', sprintf('Bearer error="%s", error_description="%s"', $e->getError(), addcslashes($e->getMessage(), '"\\')))
                ->setHeader('Cache-Control', 'no-store')
                ->setJSON(['error' => $e->getError(), 'error_description' => $e->getMessage()]);
        }

        return $this->response->setHeader('Cache-Control', 'no-store')->setJSON($claims);
    }

    /**
     * POST oauth2/revoke (RFC 7009). Always 200 for an authenticated client.
     */
    public function revoke(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }
        if ($this->hasDuplicateParameters((string) $this->request->getBody())) {
            return $this->jsonError(new OidcException('invalid_request', 'Repeated parameters.', 400, false));
        }

        try {
            $this->provider()->revoke($this->request->getPost(), $this->authorizationHeader());
        } catch (OidcException $e) {
            return $this->jsonError($e);
        }

        return $this->response->setStatusCode(200)->setHeader('Cache-Control', 'no-store')->setBody('');
    }

    // ------------------------------------------------------------------
    // RP-initiated logout
    // ------------------------------------------------------------------

    /**
     * GET oauth2/logout (OIDC RP-Initiated Logout 1.0).
     *
     * With an `id_token_hint` for the signed-in user the session ends at
     * once; otherwise the user confirms (a third party cannot sign them out).
     */
    public function logout(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        try {
            $request = $this->provider()->validateLogoutRequest($this->request->getGet());
        } catch (OidcException $e) {
            return $this->errorPage($e->getError(), $e->getError() === 'server_error' ? lang('AuthIdentityProvider.serverError') : lang('AuthIdentityProvider.invalidLogoutRequest'), $e->getStatus());
        }

        $user = $this->currentUser() ?? auth('session')->getPendingUser();
        if (! $user instanceof User) {
            return $this->finishLogout($request['redirect_uri'], $request['state']);
        }

        if ($request['sub'] !== null && hash_equals((string) ($user->uuid ?? ''), $request['sub'])) {
            auth('session')->logout();

            return $this->finishLogout($request['redirect_uri'], $request['state']);
        }

        $id = bin2hex(random_bytes(16));
        session()->set(self::LOGOUT_KEY, [
            'id'           => $id,
            'redirect_uri' => $request['redirect_uri'],
            'state'        => $request['state'],
            'created_at'   => time(),
        ]);

        return $this->response->setHeader('Cache-Control', 'no-store')->setBody($this->view($this->viewName('oidc_logout', 'logout'), [
            'logoutId' => $id,
            'client'   => $request['client'],
            'done'     => false,
        ]));
    }

    /**
     * POST oauth2/logout — the user's confirmation (CSRF).
     */
    public function confirmLogout(): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->notFound();
        }

        $pending = session(self::LOGOUT_KEY);
        session()->remove(self::LOGOUT_KEY);
        $id = $this->request->getPost('logout_request');

        if (! is_array($pending) || ! is_string($id) || ! hash_equals((string) $pending['id'], $id)
                                 || (int) $pending['created_at'] + $this->requestLifetime() < time()) {
            return $this->errorPage('invalid_request', lang('AuthIdentityProvider.requestExpired'));
        }

        if ($this->request->getPost('decision') !== 'logout') {
            return redirect()->to(site_url('/'));
        }

        if (auth('session')->loggedIn() || auth('session')->isPending()) {
            auth('session')->logout();
        }

        return $this->finishLogout($pending['redirect_uri'], $pending['state']);
    }

    /**
     * Redirects to the validated post-logout URI, or shows the signed-out page.
     */
    protected function finishLogout(?string $redirectUri, ?string $state): ResponseInterface
    {
        if ($redirectUri !== null) {
            $query = $state === null ? '' : http_build_query(['state' => $state], '', '&', PHP_QUERY_RFC3986);

            return $this->redirectToClient($query === '' ? $redirectUri : $redirectUri . (str_contains($redirectUri, '?') ? '&' : '?') . $query);
        }

        return $this->response->setHeader('Cache-Control', 'no-store')->setBody($this->view($this->viewName('oidc_logout', 'logout'), [
            'logoutId' => null,
            'client'   => null,
            'done'     => true,
        ]));
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Redirects to an already validated client URI. Unlike redirect()->to(),
     * it keeps native-app schemes (`com.example.app:/cb`) intact.
     */
    protected function redirectToClient(string $url): ResponseInterface
    {
        return redirect()->redirect($url);
    }

    /**
     * The fully signed-in session user (not a pending one).
     */
    protected function currentUser(): ?User
    {
        $auth = auth('session');

        return $auth->loggedIn() ? $auth->getUser() : null;
    }

    /**
     * Lifetime of a pending authorization request, in seconds.
     */
    protected function requestLifetime(): int
    {
        return max(60, (int) (setting('AuthIdentityProvider.authorizationRequestLifetime') ?? 600));
    }

    protected function resumeUrl(string $id): string
    {
        return url_to('oidc-authorize-resume', $id);
    }

    /**
     * Stores a validated request and returns its opaque id.
     *
     * @param array<string, mixed> $request
     */
    protected function storeRequest(array $request): string
    {
        $pending = $this->pendingRequests();

        while (count($pending) >= self::MAX_PENDING_REQUESTS) {
            array_shift($pending);
        }

        $id           = bin2hex(random_bytes(16));
        $pending[$id] = ['request' => $request, 'created_at' => time()];
        session()->set(self::REQUESTS_KEY, $pending);

        return $id;
    }

    /**
     * A pending, unexpired request entry.
     *
     * @return array<string, mixed>|null
     */
    protected function loadRequest(string $id): ?array
    {
        if (preg_match('/\A[a-f0-9]{32}\z/', $id) !== 1) {
            return null;
        }

        $entry = $this->pendingRequests()[$id] ?? null;

        return is_array($entry) && is_array($entry['request'] ?? null) ? $entry : null;
    }

    /**
     * @param array<string, mixed> $entry
     */
    protected function putRequest(string $id, array $entry): void
    {
        $pending      = $this->pendingRequests();
        $pending[$id] = $entry;
        session()->set(self::REQUESTS_KEY, $pending);
    }

    protected function forgetRequest(string $id): void
    {
        $pending = $this->pendingRequests();
        unset($pending[$id]);
        session()->set(self::REQUESTS_KEY, $pending);
    }

    /**
     * Unexpired pending requests of this session.
     *
     * @return array<string, array<string, mixed>>
     */
    protected function pendingRequests(): array
    {
        $pending = session(self::REQUESTS_KEY);
        if (! is_array($pending)) {
            return [];
        }

        $oldest = time() - $this->requestLifetime();

        return array_filter($pending, static fn ($entry): bool => is_array($entry) && (int) ($entry['created_at'] ?? 0) >= $oldest);
    }

    /**
     * RFC 6749 §3.1/§3.2: request parameters must not be repeated.
     */
    protected function hasDuplicateParameters(string $raw): bool
    {
        if ($raw === '') {
            return false;
        }

        $seen = [];

        foreach (explode('&', $raw) as $pair) {
            if ($pair === '') {
                continue;
            }
            $name = urldecode(explode('=', $pair, 2)[0]);
            if (isset($seen[$name])) {
                return true;
            }
            $seen[$name] = true;
        }

        return false;
    }

    protected function authorizationHeader(): ?string
    {
        $header = $this->request->getHeaderLine('Authorization');

        return $header === '' ? null : $header;
    }

    /**
     * The bearer token from the Authorization header, or (POST, RFC 6750
     * §2.2) the form body. Never from the query string.
     */
    protected function bearerToken(): ?string
    {
        $header = trim($this->request->getHeaderLine('Authorization'));
        if ($header !== '') {
            return preg_match('/\ABearer ([A-Za-z0-9\-._~+\/]+=*)\z/i', $header, $m) === 1 ? $m[1] : null;
        }

        if (strtoupper($this->request->getMethod()) === 'POST') {
            $token = $this->request->getPost('access_token');

            return is_string($token) && $token !== '' && strlen($token) <= 16384 ? $token : null;
        }

        return null;
    }

    /**
     * RFC 6749 §5.2 error body.
     */
    protected function jsonError(OidcException $e): ResponseInterface
    {
        if ($e->getError() === 'server_error') {
            log_message('critical', 'OpenID Connect provider misconfigured: {message}', ['message' => $e->getMessage()]);
        }

        $response = $this->response->setStatusCode($e->getStatus())
            ->setHeader('Cache-Control', 'no-store')
            ->setHeader('Pragma', 'no-cache');

        if ($e->getError() === 'invalid_client') {
            $this->setRequestUnauthorized();
            $response->setHeader('WWW-Authenticate', 'Basic realm="oauth2"');
        }

        return $response->setJSON(['error' => $e->getError(), 'error_description' => $e->getMessage()]);
    }

    protected function notFound(): ResponseInterface
    {
        return $this->response->setStatusCode(404)->setJSON(['error' => 'not_found']);
    }

    /**
     * Renders the error page (never redirects).
     */
    protected function errorPage(string $error, string $message, int $status = 400): ResponseInterface
    {
        return $this->response->setStatusCode($status)
            ->setHeader('Cache-Control', 'no-store')
            ->setBody($this->view($this->viewName('oidc_error', 'error'), ['error' => $error, 'message' => $message]));
    }

    /**
     * A configured view, falling back to the bundled one when an
     * application's published Auth config predates the provider.
     */
    protected function viewName(string $key, string $default): string
    {
        return (string) (setting('Auth.views')[$key] ?? '\Daycry\Auth\Views\oidc\\' . $default);
    }
}
