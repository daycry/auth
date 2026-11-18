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

namespace Daycry\Auth\Authentication\Authenticators;

use CodeIgniter\Exceptions\RuntimeException;
use CodeIgniter\HTTP\Request;
use Daycry\Auth\Exceptions\DpopException;
use Daycry\Auth\Interfaces\AuthenticatorInterface;
use Daycry\Auth\Interfaces\UserProviderInterface;
use Daycry\Auth\Models\LoginModel;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Result;

/**
 * Stateless JWT Authenticator
 */
class JWT extends StatelessAuthenticator implements AuthenticatorInterface
{
    /**
     * @var string Special ID Type.
     *             This Authenticator is stateless, so no `auth_identities` record.
     */
    public const ID_TYPE_JWT = 'jwt';

    protected mixed $payload = null;

    public function __construct(
        UserProviderInterface $provider,
        Request $request,
        UserIdentityModel $userIdentityModel,
        LoginModel $loginModel,
    ) {
        $this->method = self::ID_TYPE_JWT;

        parent::__construct($provider, $request, $userIdentityModel, $loginModel);
    }

    /**
     * Attempts to authenticate a user with the given $credentials.
     * Logs the user in with a successful check.
     *
     * @param array<string, mixed> $credentials Expects a `token` key
     */
    public function attempt(array $credentials = []): Result
    {
        $credentials = $this->resolveTokenCredentials($credentials);

        if (empty($credentials['token'])) {
            return $this->noTokenResult();
        }

        return $this->checkLogin($credentials);
    }

    /**
     * Checks a user's $credentials to see if they match an
     * existing user.
     *
     * In this case, $credentials has only a single valid value: token,
     * which is the plain text token to return.
     *
     * @param array<string, mixed> $credentials Expects a `token` key
     */
    public function check(array $credentials = []): Result
    {
        if (! array_key_exists('token', $credentials) || $credentials['token'] === '') {
            return $this->noTokenResult();
        }

        // Check JWT
        try {
            $jwt           = service('settings')->get('Auth.jwtAdapter');
            $this->payload = (new $jwt())->decode($credentials['token']);
        } catch (RuntimeException $e) {
            log_message('warning', 'JWT decode failed: {message}', ['message' => $e->getMessage()]);

            return new Result([
                'success' => false,
                'reason'  => $e->getMessage(),
            ]);
        }

        // The payload is either a bare scalar user id (legacy tokens) or an
        // array/object carrying {uid, tv} where `tv` is the token_version the
        // token was minted under.
        $payload      = $this->payload;
        $tokenVersion = null;

        if (is_array($payload) || is_object($payload)) {
            $data         = (array) $payload;
            $userId       = $data['uid'] ?? null;
            $tokenVersion = array_key_exists('tv', $data) ? (int) $data['tv'] : null;
        } else {
            $userId = $payload;
        }

        if ($userId === null) {
            return new Result([
                'success' => false,
                'reason'  => 'Invalid JWT: no user_id',
            ]);
        }

        // Find User
        $user = $this->provider->findById($userId);

        if ($user === null) {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.invalidUser'),
            ]);
        }

        // Applying a mandatory-MFA policy also retires access tokens minted
        // before enrollment/proof was enforced; refresh protection alone leaves
        // those password-only tokens usable until their expiry.
        $assurance = (is_array($payload) || is_object($payload)) && (((array) $payload)['mfa'] ?? false) === true;
        if (service('mfaPolicy')->requires($user) && ! $assurance) {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.passwordConfirmRequired'),
            ]);
        }

        // Access-token revocation: a token minted under an older token_version
        // (before a ban / password change / explicit revocation) is rejected.
        if ($tokenVersion !== null && (int) ($user->token_version ?? 0) !== $tokenVersion) {
            return new Result([
                'success' => false,
                'reason'  => lang('Auth.revokedToken'),
            ]);
        }

        // DPoP (RFC 9449): a bound token needs the DPoP scheme and a proof
        // signed by the bound key; unbound tokens fail when DPoP is required.
        $denied = $this->checkSenderConstraint($payload, (string) $credentials['token']);
        if ($denied instanceof Result) {
            return $denied;
        }

        return new Result([
            'success'   => true,
            'extraInfo' => $user,
        ]);
    }

    /**
     * Enforces the sender constraint of a token (`cnf.jkt`). Bound tokens are
     * checked even when DPoP is disabled later, so they can never be replayed
     * as plain Bearer tokens.
     */
    protected function checkSenderConstraint(mixed $payload, string $token): ?Result
    {
        $data = is_array($payload) || is_object($payload) ? (array) $payload : [];
        $cnf  = $data['cnf'] ?? null;
        $cnf  = is_object($cnf) ? (array) $cnf : $cnf;
        $jkt  = is_array($cnf) && is_string($cnf['jkt'] ?? null) && $cnf['jkt'] !== '' ? $cnf['jkt'] : null;

        $dpop   = (array) (setting('AuthSecurity.dpop') ?? []);
        $scheme = $this->requestScheme($token);

        if ($jkt === null) {
            if ($scheme === 'dpop' || (! empty($dpop['enabled']) && ! empty($dpop['required']))) {
                return $this->senderConstraintFailure('invalid_token');
            }

            return null;
        }

        if ($scheme !== 'dpop') {
            return $this->senderConstraintFailure('invalid_token');
        }

        try {
            $proofJkt = service('dpopProofValidator')->validate(
                $this->request->getHeaderLine('DPoP'),
                $this->request->getMethod(),
                (string) $this->request->getUri(),
                $token,
            );
        } catch (DpopException $e) {
            log_message('info', 'DPoP proof rejected: {message}', ['message' => $e->getMessage()]);

            return $this->senderConstraintFailure($e->error, $e->nonce);
        }

        return hash_equals($jkt, $proofJkt) ? null : $this->senderConstraintFailure('invalid_dpop_proof');
    }

    /**
     * Failed Result plus the RFC 9449 §7.1 challenge on the shared response.
     */
    protected function senderConstraintFailure(string $error, ?string $nonce = null): Result
    {
        $algorithms = implode(' ', (array) ((setting('AuthSecurity.dpop') ?? [])['algorithms'] ?? []));
        $response   = service('response');
        $response->setHeader('WWW-Authenticate', sprintf('DPoP error="%s", algs="%s"', $error, $algorithms));
        if ($nonce !== null) {
            $response->setHeader('DPoP-Nonce', $nonce);
        }

        return new Result([
            'success' => false,
            'reason'  => lang('Auth.badToken'),
        ]);
    }

    /**
     * Scheme the token was presented with: `dpop` or `bearer` when it is the
     * token of the current request, otherwise `bearer` (a token handed to
     * check() directly cannot carry a proof).
     */
    protected function requestScheme(string $token): string
    {
        $header = trim($this->request->getHeaderLine(service('settings')->get('Auth.authenticatorHeader')[$this->method]));

        if (preg_match('/^DPoP\s+(\S+)$/i', $header, $matches) === 1 && hash_equals($matches[1], $token)) {
            return 'dpop';
        }

        return 'bearer';
    }

    /**
     * Returns the decoded JWT payload (typically the user ID as int).
     */
    public function getPayload(): mixed
    {
        return $this->payload;
    }

    /**
     * Returns the Bearer token extracted from the Authorization header.
     * Returns an empty string when no token is present.
     */
    protected function getTokenFromRequest(): string
    {
        $tokenHeader = service('settings')->get('Auth.authenticatorHeader')[$this->method];

        return $this->parseHeader($this->request->getHeaderLine($tokenHeader));
    }

    private function parseHeader(?string $token): string
    {
        $token = trim((string) $token);

        // The auth scheme is case-insensitive (RFC 9110 §11.1) and must be
        // followed by whitespace: "BearerX" is not a Bearer credential.
        if (preg_match('/^Bearer(?:\s+(.*))?$/is', $token, $matches) === 1) {
            return trim($matches[1] ?? '');
        }

        // RFC 9449 §7.1: DPoP-bound tokens use the DPoP scheme.
        if (preg_match('/^DPoP\s+(\S+)$/i', $token, $matches) === 1) {
            return $matches[1];
        }

        return $token;
    }
}
