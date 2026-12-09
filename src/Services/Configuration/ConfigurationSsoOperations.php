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

use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Models\ConfigurationIntegrationStore;
use Daycry\Auth\Models\SsoConnectionRepository;

/**
 * @phpstan-import-type Request from ConfigurationIntegrationStore
 * @phpstan-import-type Result from ConfigurationIntegrationStore
 */
final class ConfigurationSsoOperations
{
    public const FAMILY = 'sso';

    public function __construct(private readonly ConfigurationIntegrationStore $store)
    {
    }

    /**
     * @param array<string, mixed> $input
     */
    public function draft(Organization $organization, string $actor, array $input): string
    {
        $operation = $input['operation'] ?? null;
        if (! in_array($operation, ['rename', 'enable', 'disable'], true)) {
            throw new ConfigurationException('Select an SSO operation.', 422);
        }

        $repository = $this->repository();
        $connection = $this->scopedConnection($repository, $organization, $input['target'] ?? null);
        $name       = $input['name'] ?? null;
        if ($operation === 'rename'
            && (! is_string($name) || trim($name) === '' || mb_strlen($name) > 255 || preg_match('/[\x00-\x1F\x7F]/u', $name) !== 0)) {
            throw new ConfigurationException('Enter an SSO name of up to 255 characters.', 422);
        }
        $fields = match ($operation) {
            'rename'  => ['name' => trim($name)],
            'enable'  => ['enabled' => true],
            'disable' => ['enabled' => false],
        };
        if (($fields['name'] ?? null) === $connection->name || ($fields['enabled'] ?? null) === $connection->enabled) {
            throw new ConfigurationException('The SSO request contains no changes.', 422);
        }

        return $this->store->draft(self::FAMILY, (string) $organization->uuid, $operation, $connection->uuid, $actor, $fields, $this->version($connection));
    }

    /**
     * @param Request $request
     *
     * @return Result
     */
    public function execute(array $request, Organization $organization): array
    {
        $repository = $this->repository();

        return $this->store->complete($request, function () use ($request, $repository, $organization): array {
            $connection = $this->scopedConnection($repository, $organization, $request['target']);
            if ($this->version($connection) !== $request['targetVersion']) {
                throw new ConfigurationException('The SSO connection has changed. Prepare a new request.', 409);
            }
            $name    = $request['fields']['name'] ?? null;
            $enabled = $request['fields']['enabled'] ?? null;
            if (! $repository->updateMetadata($connection, is_string($name) ? $name : null, is_bool($enabled) ? $enabled : null)) {
                throw new ConfigurationException('The SSO operation could not be applied.', 409);
            }

            return ['id' => (string) $connection->uuid, 'secret' => null];
        });
    }

    private function scopedConnection(SsoConnectionRepository $repository, Organization $organization, mixed $target): SsoConnection
    {
        $connection = is_string($target) ? $repository->findByUuid($target) : null;
        if ($connection === null || $connection->uuid !== $target || $connection->organization_id !== $organization->id) {
            throw new ConfigurationException('SSO connection not found in this organization.', 404);
        }

        return $connection;
    }

    private function version(SsoConnection $connection): string
    {
        return hash('sha256', json_encode([$connection->toPublicArray(), $connection->config], JSON_THROW_ON_ERROR));
    }

    private function repository(): SsoConnectionRepository
    {
        $repository = service('ssoConnectionRepository');
        if ($repository::class !== SsoConnectionRepository::class || ! $repository->usesConnection($this->store->connection())) {
            throw new ConfigurationException('SSO changes require the bundled repository and a shared configuration database connection.', 503);
        }

        return $repository;
    }
}
