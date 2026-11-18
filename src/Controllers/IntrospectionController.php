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
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\User;

/**
 * OAuth 2.0 Token Introspection (RFC 7662): `POST auth/introspect`.
 *
 * Machine-to-machine endpoint (route group `introspection`, registered only
 * when `AuthSecurity::$introspection['enabled']` is true). Exempt it from the
 * CSRF filter. Callers authenticate with HTTP Basic (a configured client) or a
 * personal access token that explicitly holds the introspection scope.
 */
class IntrospectionController extends BaseAuthController
{
    /**
     * {@inheritDoc}
     */
    protected function getValidationRules(): array
    {
        return [];
    }

    /**
     * Introspects `token` (form parameter), optionally hinted by `token_type_hint`.
     */
    public function introspect(): ResponseInterface
    {
        $config = (array) (setting('AuthSecurity.introspection') ?? []);

        if (empty($config['enabled'])) {
            return $this->json(['error' => 'not_found'], 404);
        }

        if (! $this->authenticateCaller($config)) {
            return $this->json(['error' => 'invalid_client'], 401)
                ->setHeader('WWW-Authenticate', 'Basic realm="introspection", Bearer realm="introspection"');
        }

        $token = $this->request->getPost('token');
        $hint  = $this->request->getPost('token_type_hint');

        if (! is_string($token) || $token === '') {
            return $this->json(['error' => 'invalid_request'], 400);
        }

        $result = service('tokenIntrospector')->introspect($token, is_string($hint) ? $hint : null);

        return $this->json(($result['active'] ?? false) === true ? $result : ['active' => false]);
    }

    /**
     * Authenticates the caller: HTTP Basic against `clients` (SHA-256 of the
     * secret, constant-time) or a Bearer access token with the scope.
     *
     * @param array<string, mixed> $config
     */
    protected function authenticateCaller(array $config): bool
    {
        $header = trim($this->request->getHeaderLine('Authorization'));

        if (preg_match('/^Basic\s+([A-Za-z0-9+\/=]{1,1024})$/i', $header, $m) === 1) {
            return $this->authenticateClient((array) ($config['clients'] ?? []), $m[1]);
        }

        if (preg_match('/^Bearer\s+(\S{1,1024})$/i', $header, $m) === 1) {
            return $this->authenticateAccessToken($m[1], (string) ($config['scope'] ?? 'tokens.introspect'));
        }

        return false;
    }

    /**
     * RFC 6749 §2.3.1 client_secret_basic.
     *
     * @param array<array-key, mixed> $clients
     */
    protected function authenticateClient(array $clients, string $encoded): bool
    {
        $decoded = base64_decode($encoded, true);
        if ($decoded === false || ! str_contains($decoded, ':')) {
            return false;
        }

        [$clientId, $secret] = explode(':', $decoded, 2);
        $clientId            = urldecode($clientId);
        $secret              = urldecode($secret);
        $expected            = $clients[$clientId] ?? null;
        $valid               = is_string($expected) && preg_match('/^[0-9a-fA-F]{64}$/', $expected) === 1;

        // Always compare, so an unknown client costs the same as a wrong secret.
        $matches = hash_equals($valid ? strtolower($expected) : str_repeat('0', 64), hash('sha256', $secret));

        return $valid && $clientId !== '' && $secret !== '' && $matches;
    }

    /**
     * A live personal access token that lists the scope explicitly (the `*`
     * wildcard of ordinary user tokens does not grant introspection).
     */
    protected function authenticateAccessToken(string $raw, string $scope): bool
    {
        $token = service('accessTokenRepository')->getAccessTokenByRawTokenWithUser($raw);
        if ($token === null || $scope === '') {
            return false;
        }

        $user = $token->user();
        if (! $user instanceof User || $user->isBanned()) {
            return false;
        }

        $lifetime = (int) setting('AuthSecurity.unusedAccessTokenLifetime');
        if ($token->last_used_at instanceof Time && $token->last_used_at->isBefore(Time::now()->subSeconds($lifetime))) {
            return false;
        }

        return is_array($token->scopes) && in_array($scope, $token->scopes, true);
    }

    /**
     * JSON response that is never cached (RFC 7662 §4).
     *
     * @param array<string, mixed> $body
     */
    protected function json(array $body, int $status = 200): ResponseInterface
    {
        return $this->response->setStatusCode($status)
            ->setHeader('Cache-Control', 'no-store')
            ->setHeader('Pragma', 'no-cache')
            ->setJSON($body);
    }
}
