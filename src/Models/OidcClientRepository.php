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

namespace Daycry\Auth\Models;

use CodeIgniter\Database\BaseConnection;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Interfaces\OidcClientRepositoryInterface;
use InvalidArgumentException;

/**
 * Default OpenID Connect client storage (`service('oidcClientRepository')`).
 *
 * Client secrets are 256-bit random values returned once and stored as a
 * SHA-256 hash; verification is constant time.
 */
class OidcClientRepository implements OidcClientRepositoryInterface
{
    /**
     * Upper bounds that keep a registration sane.
     */
    protected const MAX_URIS = 20;

    protected const MAX_URI_LENGTH = 2000;
    protected const MAX_NAME       = 255;

    public function __construct(protected OidcClientModel $model)
    {
    }

    /**
     * {@inheritDoc}
     */
    public function findByClientId(string $clientId): ?OidcClient
    {
        if ($clientId === '' || strlen($clientId) > 64) {
            return null;
        }

        /** @var OidcClient|null $client */
        $client = $this->model->where('client_id', $clientId)->first();

        return $client;
    }

    /**
     * {@inheritDoc}
     */
    public function findById(int $id): ?OidcClient
    {
        /** @var OidcClient|null $client */
        $client = $this->model->find($id);

        return $client;
    }

    /**
     * {@inheritDoc}
     */
    public function create(
        string $name,
        array $redirectUris,
        array $postLogoutRedirectUris = [],
        array $scopes = ['openid'],
        string $authMethod = OidcClient::AUTH_BASIC,
        bool $firstParty = false,
    ): array {
        $registration = $this->normalizeRegistration($name, $redirectUris, $postLogoutRedirectUris, $scopes, $authMethod);
        $secret       = $authMethod === OidcClient::AUTH_NONE ? null : $this->newSecret();
        $clientId     = bin2hex(random_bytes(16));

        $id = $this->model->insert([
            'client_id'                  => $clientId,
            'secret_hash'                => $secret === null ? null : hash('sha256', $secret),
            'name'                       => $registration['name'],
            'redirect_uris'              => json_encode($registration['redirectUris'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            'post_logout_redirect_uris'  => json_encode($registration['postLogoutRedirectUris'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            'allowed_scopes'             => json_encode($registration['scopes'], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            'first_party'                => $firstParty ? 1 : 0,
            'token_endpoint_auth_method' => $authMethod,
        ]);
        if ($id === false) {
            throw new DatabaseException('The OpenID Connect client could not be stored.');
        }

        $client = $this->findById((int) $id);
        if (! $client instanceof OidcClient) {
            throw new DatabaseException('The OpenID Connect client could not be stored.');
        }

        return ['client' => $client, 'secret' => $secret];
    }

    /**
     * @param list<string> $redirectUris
     * @param list<string> $postLogoutRedirectUris
     * @param list<string> $scopes
     *
     * @return array{name: string, redirectUris: list<string>, postLogoutRedirectUris: list<string>, scopes: list<string>, authMethod: string}
     */
    public function normalizeRegistration(string $name, array $redirectUris, array $postLogoutRedirectUris, array $scopes, string $authMethod): array
    {
        $name = $this->normalizeName($name);
        if (! in_array($authMethod, OidcClient::AUTH_METHODS, true)) {
            throw new InvalidArgumentException('Unsupported token endpoint auth method: ' . $authMethod);
        }

        $redirectUris = $this->normalizeUris($redirectUris, 'redirect');
        if ($redirectUris === []) {
            throw new InvalidArgumentException('At least one redirect URI is required.');
        }
        $postLogoutRedirectUris = $this->normalizeUris($postLogoutRedirectUris, 'post-logout redirect');

        $scopes = array_values(array_unique(array_filter($scopes, static fn (string $scope): bool => $scope !== '')));

        foreach ($scopes as $scope) {
            if (preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]{1,64}\z/', $scope) !== 1) {
                throw new InvalidArgumentException('Invalid scope: ' . $scope);
            }
        }
        if (! in_array('openid', $scopes, true)) {
            array_unshift($scopes, 'openid');
        }

        return compact('name', 'redirectUris', 'postLogoutRedirectUris', 'scopes', 'authMethod');
    }

    public function normalizeName(string $name): string
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > self::MAX_NAME) {
            throw new InvalidArgumentException('The client name is required (max ' . self::MAX_NAME . ' characters).');
        }

        return $name;
    }

    public function rename(OidcClient $client, string $name): bool
    {
        $name    = $this->normalizeName($name);
        $updated = $this->model->where('name', $client->name)->where('revoked_at')->update($client->id, ['name' => $name]);

        return $updated && $this->model->builder()->db()->affectedRows() === 1;
    }

    public function usesConnection(BaseConnection $db): bool
    {
        return $this->model->builder()->db() === $db;
    }

    /**
     * {@inheritDoc}
     */
    public function all(): array
    {
        /** @var list<OidcClient> $rows */
        $rows = $this->model->orderBy('id', 'ASC')->findAll();

        return $rows;
    }

    /**
     * {@inheritDoc}
     */
    public function revoke(string $clientId): bool
    {
        $client = $this->findByClientId($clientId);
        if (! $client instanceof OidcClient || $client->isRevoked()) {
            return false;
        }

        $this->model->builder()->where('id', $client->id)->where('revoked_at')
            ->update(['revoked_at' => Time::now()->format('Y-m-d H:i:s')]);

        return $this->model->builder()->db()->affectedRows() === 1;
    }

    /**
     * {@inheritDoc}
     */
    public function rotateSecret(string $clientId): ?string
    {
        $client = $this->findByClientId($clientId);

        return $client instanceof OidcClient ? $this->rotateCurrentSecret($client) : null;
    }

    public function rotateCurrentSecret(OidcClient $client): ?string
    {
        if ($client->isRevoked() || $client->isPublic()) {
            return null;
        }

        $secret  = $this->newSecret();
        $updated = $this->model->where('secret_hash', $client->secret_hash)->where('revoked_at')
            ->update($client->id, ['secret_hash' => hash('sha256', $secret)]);

        return $updated && $this->model->builder()->db()->affectedRows() === 1 ? $secret : null;
    }

    /**
     * {@inheritDoc}
     */
    public function verifySecret(OidcClient $client, string $secret): bool
    {
        $stored = (string) ($client->secret_hash ?? '');
        // Always hash and compare, so timing does not reveal a public client.
        $match = hash_equals($stored !== '' ? $stored : str_repeat('0', 64), hash('sha256', $secret));

        return $stored !== '' && $secret !== '' && $match;
    }

    /**
     * A 256-bit random secret, base64url encoded (43 characters).
     */
    protected function newSecret(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    /**
     * Validates redirect URIs: absolute, no fragment, https (http only for
     * loopback hosts) or a private-use scheme of a native app (RFC 8252).
     *
     * @param list<mixed> $uris
     *
     * @return list<string>
     */
    protected function normalizeUris(array $uris, string $label): array
    {
        $valid = [];

        foreach ($uris as $uri) {
            if (! is_string($uri)) {
                throw new InvalidArgumentException('Invalid ' . $label . ' URI.');
            }
            $uri = trim($uri);
            if ($uri === '') {
                continue;
            }
            if (strlen($uri) > self::MAX_URI_LENGTH || preg_match('/[\x00-\x20\x7F]/', $uri) === 1 || str_contains($uri, '#')) {
                throw new InvalidArgumentException('Invalid ' . $label . ' URI: ' . $uri);
            }

            $parts  = parse_url($uri);
            $scheme = strtolower((string) ($parts['scheme'] ?? ''));
            $host   = strtolower((string) ($parts['host'] ?? ''));
            if ($parts === false || $scheme === '' || isset($parts['user']) || isset($parts['pass'])) {
                throw new InvalidArgumentException('Invalid ' . $label . ' URI: ' . $uri);
            }

            $allowed = match (true) {
                $scheme === 'https' => $host !== '',
                $scheme === 'http'  => in_array($host, ['localhost', '127.0.0.1', '[::1]'], true),
                // Private-use URI scheme of a native app (reverse domain name).
                default => str_contains($scheme, '.') && preg_match('/\A[a-z][a-z0-9+.-]*\z/', $scheme) === 1,
            };
            if (! $allowed) {
                throw new InvalidArgumentException('The ' . $label . ' URI must use https (http only for loopback): ' . $uri);
            }

            $valid[] = $uri;
        }

        $valid = array_values(array_unique($valid));
        if (count($valid) > self::MAX_URIS) {
            throw new InvalidArgumentException('Too many ' . $label . ' URIs (max ' . self::MAX_URIS . ').');
        }

        return $valid;
    }
}
