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

use CodeIgniter\Exceptions\LogicException;
use CodeIgniter\HTTP\ResponseInterface;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\DpopException;
use Daycry\Auth\Interfaces\JWTAdapterInterface;
use Daycry\Auth\Interfaces\SenderConstrainedRefreshTokenInterface;
use Daycry\Auth\Validation\ValidationRules;

/**
 * JwtController
 *
 * Stateless JWT authentication with refresh token rotation.
 * Access tokens are short-lived JWTs; refresh tokens are
 * long-lived opaque tokens stored in the identities table.
 *
 * Routes (add to your app):
 *   $routes->post('auth/jwt/login',   'Daycry\Auth\Controllers\JwtController::login',   ['as' => 'jwt-login']);
 *   $routes->post('auth/jwt/refresh', 'Daycry\Auth\Controllers\JwtController::refresh', ['as' => 'jwt-refresh']);
 *   $routes->post('auth/jwt/logout',  'Daycry\Auth\Controllers\JwtController::logout',  ['as' => 'jwt-logout']);
 */
class JwtController extends BaseAuthController
{
    /**
     * {@inheritDoc}
     */
    protected function getValidationRules(): array
    {
        $rules = new ValidationRules();

        return $rules->getLoginRules();
    }

    /**
     * Authenticate with email+password.
     *
     * Returns a short-lived JWT access token and a long-lived refresh token.
     *
     * POST body: email, password
     * Response JSON: access_token, refresh_token, token_type
     */
    public function login(): ResponseInterface
    {
        $rules    = $this->getValidationRules();
        $postData = $this->authRequestData();

        // DPoP (RFC 9449): validate the proof before anything else.
        $jkt = null;
        if (($denied = $this->resolveDpopKey($jkt)) !== null) {
            return $denied;
        }

        if (! $this->validateRequest($postData, $rules)) {
            return $this->response->setStatusCode(422)->setJSON([
                'message' => $this->validator->getErrors(),
            ]);
        }

        $credentials = $this->extractLoginCredentials();

        $authenticator = $this->getSessionAuthenticator();
        $result        = $authenticator->check($credentials);

        if (! $result->isOK()) {
            return $this->response->setStatusCode(401)->setJSON([
                'message' => $result->reason(),
            ]);
        }

        $user = $result->extraInfo();

        $mfaVerified = $this->verifyLoginMfa($user);
        if (($denied = $this->mandatoryMfaDenial($user, $mfaVerified)) !== null) {
            return $denied;
        }

        $authenticator->getLockoutManager()->resetOnSuccess($user);

        return $this->response->setJSON($this->buildTokenResponse($user, null, $mfaVerified, $jkt));
    }

    /**
     * Exchange a valid refresh token for a new access token and rotated refresh token.
     *
     * POST body: user_id, refresh_token
     * Response JSON: access_token, refresh_token, token_type
     */
    public function refresh(): ResponseInterface
    {
        $userId       = (int) $this->authInput('user_id');
        $refreshToken = (string) $this->authInput('refresh_token');

        if ($userId === 0 || $refreshToken === '') {
            return $this->response->setStatusCode(401)->setJSON([
                'message' => lang('Auth.invalidRefreshToken'),
            ]);
        }

        $user = auth()->getProvider()->findById($userId);

        // A banned user must not obtain new tokens, even if a refresh token
        // survived the ban (e.g. the status was changed outside User::ban()).
        if ($user === null || $user->isBanned()) {
            return $this->response->setStatusCode(401)->setJSON([
                'message' => lang('Auth.invalidUser'),
            ]);
        }

        $repository  = service('jwtTokenRepository');
        $identity    = $repository->getRefreshToken($userId, $refreshToken);
        $metadata    = $identity === null ? [] : json_decode((string) $identity->extra, true);
        $mfaVerified = is_array($metadata) && ($metadata['mfa_verified'] ?? false) === true;
        if ($identity !== null && ($denied = $this->mandatoryMfaDenial($user, $mfaVerified)) !== null) {
            return $denied;
        }

        // A DPoP-bound family only rotates with a proof signed by its key; the
        // token is not consumed when the proof is missing or from another key.
        $boundJkt = $identity !== null && $repository instanceof SenderConstrainedRefreshTokenInterface
            ? $repository->refreshTokenKey($identity)
            : null;
        $jkt = null;
        if (($denied = $this->resolveDpopKey($jkt, $boundJkt !== null)) !== null) {
            return $denied;
        }
        if ($boundJkt !== null && ($jkt === null || ! hash_equals($boundJkt, $jkt))) {
            return $this->dpopError(DpopException::invalid('proof key does not match the refresh token binding'));
        }

        $replacement = bin2hex(random_bytes(32));
        $expiresAt   = Time::now()->addSeconds((int) setting('AuthSecurity.jwtRefreshLifetime'))->format('Y-m-d H:i:s');
        if (! service('jwtTokenRepository')->rotateRefreshToken($userId, $refreshToken, $replacement, $expiresAt)) {
            return $this->response->setStatusCode(401)->setJSON(['message' => lang('Auth.invalidRefreshToken')]);
        }
        // An unbound family presented with a proof is upgraded to that key.
        if ($jkt !== null && $boundJkt === null) {
            $this->bindRefreshToken($userId, $replacement, $jkt);
        }

        return $this->response->setJSON($this->buildTokenResponse($user, $replacement, $mfaVerified, $jkt));
    }

    /**
     * Revoke the refresh token (stateless logout).
     *
     * POST body: user_id, refresh_token
     * Response JSON: message
     */
    public function logout(): ResponseInterface
    {
        $userId       = (int) $this->authInput('user_id');
        $refreshToken = (string) $this->authInput('refresh_token');

        if ($userId > 0 && $refreshToken !== '') {
            $repository = service('jwtTokenRepository');
            $identity   = $repository->getRefreshToken($userId, $refreshToken);

            if ($identity !== null) {
                $repository->softRevokeRefreshToken((int) $identity->id, $userId, 'logout');
            }
        }

        return $this->response->setJSON(['message' => lang('Auth.successLogout')]);
    }

    /**
     * Validates the request's DPoP proof when DPoP is enabled (or the refresh
     * token is bound) and stores its key thumbprint in $jkt. Returns an error
     * response when the proof is invalid, or missing while required.
     */
    protected function resolveDpopKey(?string &$jkt, bool $bound = false): ?ResponseInterface
    {
        $config = (array) (setting('AuthSecurity.dpop') ?? []);
        $jkt    = null;

        if (empty($config['enabled']) && ! $bound) {
            return null;
        }

        $proof = $this->request->getHeaderLine('DPoP');
        if ($proof === '') {
            return ! empty($config['required']) || $bound
                ? $this->dpopError(DpopException::invalid('missing proof'))
                : null;
        }

        try {
            $jkt = service('dpopProofValidator')->validate($proof, $this->request->getMethod(), (string) $this->request->getUri());
        } catch (DpopException $e) {
            return $this->dpopError($e);
        }

        return null;
    }

    /**
     * RFC 9449 section 5 token-endpoint error (400) with an optional fresh nonce.
     */
    protected function dpopError(DpopException $e): ResponseInterface
    {
        log_message('info', 'DPoP proof rejected at the token endpoint: {message}', ['message' => $e->getMessage()]);

        if ($e->nonce !== null) {
            $this->response->setHeader('DPoP-Nonce', $e->nonce);
        }

        return $this->response->setStatusCode(400)
            ->setHeader('Cache-Control', 'no-store')
            ->setJSON(['error' => $e->error, 'message' => lang('Auth.badToken')]);
    }

    /**
     * Binds a refresh token to a DPoP key; fails closed when the configured
     * repository cannot store the binding.
     */
    protected function bindRefreshToken(int $userId, string $rawRefresh, string $jkt): void
    {
        $repository = service('jwtTokenRepository');

        if (! $repository instanceof SenderConstrainedRefreshTokenInterface) {
            throw new LogicException('DPoP needs a jwtTokenRepository implementing ' . SenderConstrainedRefreshTokenInterface::class . '.');
        }

        $repository->bindRefreshTokenKey($userId, $rawRefresh, $jkt);
    }

    /**
     * Password-only JWT grants cannot satisfy a mandatory second factor.
     */
    protected function mandatoryMfaDenial(User $user, bool $verified): ?ResponseInterface
    {
        $policy = service('mfaPolicy');
        if (! $policy->requires($user) || $verified) {
            return null;
        }

        return $this->response->setStatusCode(403)->setJSON([
            'message' => lang('Auth.passwordConfirmRequired'),
            'error'   => $policy->hasFactor($user) ? 'mfa_required' : 'mfa_enrollment_required',
        ]);
    }

    /**
     * Verify a code or a second-factor proof bound to this same live session.
     */
    protected function verifyLoginMfa(User $user): bool
    {
        $session = $this->getSessionAuthenticator();
        $policy  = service('mfaPolicy');
        if (! $policy->hasFactor($user)) {
            return false;
        }
        if ($session->loggedIn() && (string) $session->getUser()?->id === (string) $user->id && $policy->verified($user)) {
            return true;
        }

        $code = (string) $this->authInput('mfa_code');
        if ($code === '') {
            return false;
        }
        if (($user->hasTotpEnabled() && $user->verifyTotpCode($code)) || $user->consumeBackupCode($code)) {
            return true;
        }
        $session->getLockoutManager()->recordFailedAttempt($user);

        return false;
    }

    /**
     * Builds the token pair response for a given user.
     *
     * Generates a JWT access token (via the configured adapter) and a new
     * opaque refresh token stored in the identities table.
     *
     * @param User $user
     *
     * @return array<string, mixed>
     */
    private function buildTokenResponse(object $user, ?string $rotatedRefresh = null, bool $mfaVerified = false, ?string $jkt = null): array
    {
        // Generate access token via the configured JWT adapter. The payload
        // embeds the user's current token_version so the token can be revoked
        // wholesale (ban / password change) without a per-token denylist.
        $adapterClass = setting('Auth.jwtAdapter');
        /** @var JWTAdapterInterface $adapter */
        $adapter = new $adapterClass();
        $payload = [
            'uid' => $user->id,
            'tv'  => (int) ($user->token_version ?? 0),
            'mfa' => $mfaVerified,
        ];
        if ($jkt !== null) {
            // RFC 9449 section 6: confirmation claim with the JWK SHA-256 thumbprint.
            $payload['cnf'] = ['jkt' => $jkt];
        }
        $accessToken = $adapter->encode($payload);

        // Generate and persist a new refresh token
        $rawRefresh = $rotatedRefresh ?? bin2hex(random_bytes(32));
        $expiresAt  = Time::now()
            ->addSeconds((int) setting('AuthSecurity.jwtRefreshLifetime'))
            ->format('Y-m-d H:i:s');

        if ($rotatedRefresh === null) {
            service('jwtTokenRepository')->createRefreshToken((int) $user->id, $rawRefresh, $expiresAt, $mfaVerified);
            if ($jkt !== null) {
                $this->bindRefreshToken((int) $user->id, $rawRefresh, $jkt);
            }
        }

        return [
            'access_token'  => $accessToken,
            'refresh_token' => $rawRefresh,
            'user_id'       => $user->id,
            'token_type'    => $jkt === null ? 'Bearer' : 'DPoP',
        ];
    }
}
