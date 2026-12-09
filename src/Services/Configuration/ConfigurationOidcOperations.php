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

namespace Daycry\Auth\Services\Configuration;

use CodeIgniter\Events\Events;
use Daycry\Auth\Entities\OidcClient;
use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Models\ConfigurationIntegrationStore;
use Daycry\Auth\Models\OidcClientRepository;
use Daycry\Auth\Models\OidcConsentRepository;
use Daycry\Auth\Models\OidcTokenRepository;
use InvalidArgumentException;
use Throwable;

/**
 * @phpstan-import-type Request from ConfigurationIntegrationStore
 * @phpstan-import-type Result from ConfigurationIntegrationStore
 *
 * @phpstan-type Registration array{name: string, redirectUris: list<string>, postLogoutRedirectUris: list<string>, scopes: list<string>, authMethod: string}
 */
final class ConfigurationOidcOperations
{
    public const FAMILY = 'oidc';

    public function __construct(private readonly ConfigurationIntegrationStore $store)
    {
    }

    /**
     * @param array<string, mixed> $input
     */
    public function draft(string $actor, array $input): string
    {
        $repository = $this->repository();
        $operation  = $input['operation'] ?? null;
        if (! in_array($operation, ['create', 'rename', 'rotate', 'revoke'], true)) {
            throw new ConfigurationException('Select an OpenID Connect operation.', 422);
        }

        $target  = null;
        $version = null;
        if ($operation !== 'create') {
            $id     = $input['target'] ?? '';
            $client = is_string($id) ? $repository->findByClientId($id) : null;
            if ($client === null || $client->client_id !== $id || $client->isRevoked()) {
                throw new ConfigurationException('Active OpenID Connect client not found.', 404);
            }
            if ($operation === 'rotate' && $client->isPublic()) {
                throw new ConfigurationException('Public clients do not have a client secret.', 422);
            }

            $target  = $client->client_id;
            $version = $this->version($client);
        }

        $fields = match ($operation) {
            'create' => $this->registration($repository, $input),
            'rename' => ['name' => $this->name($repository, $input['name'] ?? null)],
            default  => [],
        };

        return $this->store->draft(self::FAMILY, '', $operation, $target, $actor, $fields, $version);
    }

    /**
     * @param Request $request
     *
     * @return Result
     */
    public function execute(array $request): array
    {
        $repository = $this->repository();
        $result     = $this->store->complete($request, function () use ($request, $repository): array {
            $fields = $request['fields'];
            if ($request['operation'] === 'create') {
                $registration = $this->registration($repository, $fields);
                $created      = $repository->create(
                    $registration['name'],
                    $registration['redirectUris'],
                    $registration['postLogoutRedirectUris'],
                    $registration['scopes'],
                    $registration['authMethod'],
                );

                return ['id' => $created['client']->client_id, 'secret' => $created['secret']];
            }

            $client = $request['target'] === null ? null : $repository->findByClientId($request['target']);
            if ($client === null || $client->client_id !== $request['target'] || $client->isRevoked() || $this->version($client) !== $request['targetVersion']) {
                throw new ConfigurationException('The OpenID Connect client has changed. Prepare a new request.', 409);
            }

            $secret  = null;
            $applied = match ($request['operation']) {
                'rename' => $repository->rename($client, $this->name($repository, $fields['name'] ?? null)),
                'rotate' => ($secret = $repository->rotateCurrentSecret($client)) !== null,
                'revoke' => $this->revoke($repository, $client),
                default  => false,
            };
            if (! $applied) {
                throw new ConfigurationException('The OpenID Connect operation could not be applied.', 409);
            }

            return ['id' => $client->client_id, 'secret' => $secret];
        });

        if ($request['operation'] === 'revoke') {
            try {
                Events::trigger('oidc-client-revoked', $result['id']);
            } catch (Throwable $e) {
                log_message('error', 'OpenID Connect revocation listener failed after commit ({type}).', ['type' => $e::class]);
            }
        }

        return $result;
    }

    private function revoke(OidcClientRepository $repository, OidcClient $client): bool
    {
        $db       = $this->store->connection();
        $tokens   = service('oidcTokenRepository');
        $consents = service('oidcConsentRepository');
        if ($tokens::class !== OidcTokenRepository::class || $consents::class !== OidcConsentRepository::class
                                                          || ! $tokens->usesConnection($db) || ! $consents->usesConnection($db)) {
            throw new ConfigurationException('OpenID Connect revocation requires the bundled token and consent repositories on the configuration database connection.', 503);
        }
        if (! $repository->revoke($client->client_id)) {
            return false;
        }
        $tokens->revokeForClient((int) $client->id);
        $consents->revokeForClient((int) $client->id);

        return true;
    }

    private function repository(): OidcClientRepository
    {
        $repository = service('oidcClientRepository');
        if ($repository::class !== OidcClientRepository::class || ! $repository->usesConnection($this->store->connection())) {
            throw new ConfigurationException('OpenID Connect changes require the bundled client repository and a shared configuration database connection.', 503);
        }

        return $repository;
    }

    private function version(OidcClient $client): string
    {
        return hash('sha256', json_encode([
            $client->id, $client->name, $client->secret_hash, $client->token_endpoint_auth_method,
            $client->redirectUris(), $client->postLogoutRedirectUris(), $client->allowedScopes(), $client->isFirstParty(),
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @param array<string, mixed> $input
     *
     * @return Registration
     */
    private function registration(OidcClientRepository $repository, array $input): array
    {
        $method = $input['authMethod'] ?? OidcClient::AUTH_BASIC;
        if (! is_string($method)) {
            throw new ConfigurationException('Choose an OpenID Connect client authentication method.', 422);
        }

        try {
            return $repository->normalizeRegistration(
                $this->name($repository, $input['name'] ?? null),
                $this->list($input['redirectUris'] ?? '', '/\R/u'),
                $this->list($input['postLogoutRedirectUris'] ?? '', '/\R/u'),
                $this->list($input['scopes'] ?? 'openid', '/\s+/u'),
                $method,
            );
        } catch (InvalidArgumentException) {
            throw new ConfigurationException('Check the OpenID Connect redirect URIs, scopes and authentication method.', 422);
        }
    }

    private function name(OidcClientRepository $repository, mixed $name): string
    {
        if (! is_string($name) || ! mb_check_encoding($name, 'UTF-8') || preg_match('/[\x00-\x1F\x7F]/', $name) !== 0) {
            throw new ConfigurationException('Enter an OpenID Connect client name.', 422);
        }

        try {
            return $repository->normalizeName($name);
        } catch (InvalidArgumentException) {
            throw new ConfigurationException('Enter a client name of up to 255 characters.', 422);
        }
    }

    /**
     * @return list<string>
     */
    private function list(mixed $value, string $separator): array
    {
        if (is_string($value) && strlen($value) <= 15000) {
            $items = preg_split($separator, trim($value), -1, PREG_SPLIT_NO_EMPTY);
            if ($items !== false) {
                return $items;
            }
        }
        if (is_array($value) && array_is_list($value) && array_filter($value, is_string(...)) === $value) {
            return $value;
        }

        throw new ConfigurationException('The supplied list is invalid or too long.', 422);
    }
}
