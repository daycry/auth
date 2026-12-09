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
use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Models\ConfigurationIntegrationStore;
use Daycry\Auth\Models\ScimTokenRepository;

/**
 * @phpstan-import-type Request from ConfigurationIntegrationStore
 * @phpstan-import-type Result from ConfigurationIntegrationStore
 */
final class ConfigurationIntegrations
{
    public const SCIM = 'scim';

    public function __construct(private readonly ConfigurationAccess $access, private readonly ConfigurationIntegrationStore $store)
    {
    }

    public function organization(string $actor, string $scope): Organization
    {
        if ($this->canView($actor, self::SCIM, $scope)) {
            $organization = service('organizationRepository')->findByIdentifier($scope);
            if ($organization !== null && (string) $organization->uuid === $scope) {
                return $organization;
            }
        }

        throw new ConfigurationException('Organization not found.', 404);
    }

    /**
     * @param array<string, mixed> $input
     */
    public function draftScim(string $actor, string $scope, array $input): string
    {
        $this->access->authorize($actor, ConfigurationAccess::SCIM_MANAGE);
        $organization = $this->organization($actor, $scope);
        $repository   = $this->scimRepository();
        $operation    = $input['operation'] ?? null;
        if (! in_array($operation, ['issue', 'rotate', 'revoke'], true)) {
            throw new ConfigurationException('Select a SCIM operation.', 422);
        }

        $target = null;
        if ($operation !== 'issue') {
            $target = $input['target'] ?? '';
            if (! is_string($target) || preg_match('/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/', $target) !== 1
                                     || $repository->findUnrevoked($organization->id, $target) === null) {
                throw new ConfigurationException('Active SCIM token not found in this organization.', 404);
            }
        }

        $fields = [];
        if ($operation !== 'revoke') {
            $name = $input['name'] ?? '';
            $days = filter_var($input['days'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 365]]);
            if (! is_string($name) || trim($name) === '' || mb_strlen($name) > 255 || preg_match('/[\x00-\x1F\x7F]/', $name) !== 0 || $days === false) {
                throw new ConfigurationException('Enter a token name and an expiry from 1 to 365 days.', 422);
            }
            $fields = ['name' => trim($name), 'days' => $days];
        }

        return $this->store->draft(self::SCIM, $scope, $operation, $target, $actor, $fields);
    }

    /**
     * @param array<string, mixed> $input
     */
    public function draftOidc(string $actor, array $input): string
    {
        $this->access->authorize($actor, ConfigurationAccess::OIDC_VIEW);
        $this->access->authorize($actor, ConfigurationAccess::OIDC_MANAGE);

        return (new ConfigurationOidcOperations($this->store))->draft($actor, $input);
    }

    /**
     * @param array<string, mixed> $input
     */
    public function draftSso(string $actor, string $scope, array $input): string
    {
        $this->access->authorize($actor, ConfigurationAccess::SSO_MANAGE);
        $organization = $this->organization($actor, $scope);

        return (new ConfigurationSsoOperations($this->store))->draft($organization, $actor, $input);
    }

    /**
     * @return list<Request>
     */
    public function recent(string $actor, string $family, string $scope): array
    {
        if (! $this->canView($actor, $family, $scope)) {
            throw new ConfigurationException('Integration not found.', 404);
        }

        return $this->store->recent($family, $scope, $this->canReview($actor, $family, $scope) ? null : $actor);
    }

    /**
     * @return Request
     */
    public function review(string $id, string $actor): array
    {
        $request = $this->store->request($id);
        if (! $this->canView($actor, $request['family'], $request['scope'])
            || ($request['author'] !== $actor && ! $this->canReview($actor, $request['family'], $request['scope']))) {
            throw new ConfigurationException('Integration request not found.', 404);
        }

        return $request;
    }

    /**
     * @param Request $request
     */
    public function mayApprove(array $request, string $actor): bool
    {
        return $request['author'] !== $actor && $request['approvedAt'] === null && $request['completedAt'] === null
            && $this->canReview($actor, $request['family'], $request['scope']);
    }

    /**
     * @param Request $request
     */
    public function mayExecute(array $request, string $actor): bool
    {
        return $request['author'] === $actor && $request['completedAt'] === null
            && $this->canManage($actor, $request['family'], $request['scope'])
            && $request['approver'] !== null && $this->canReview($request['approver'], $request['family'], $request['scope'])
            && $this->access->hasCurrentApproval($request['approver'], $request['approvedAt'], ConfigurationAccess::INTEGRATION_APPROVE);
    }

    public function approve(string $id, string $actor): void
    {
        $request = $this->review($id, $actor);
        if (! $this->mayApprove($request, $actor) || ! $this->canManage($request['author'], $request['family'], $request['scope'])) {
            throw new ConfigurationException('An independent authorized reviewer is required.', 403);
        }

        $this->store->approve($id, $actor);
    }

    /**
     * @return Result
     */
    public function execute(string $id, string $actor): array
    {
        $request = $this->review($id, $actor);
        if (! $this->mayExecute($request, $actor)) {
            throw new ConfigurationException('The operation requires a current approval and an authorized author.', 409);
        }
        if ($request['family'] === ConfigurationOidcOperations::FAMILY) {
            return (new ConfigurationOidcOperations($this->store))->execute($request);
        }

        $organization = $this->organization($actor, $request['scope']);
        if ($request['family'] === ConfigurationSsoOperations::FAMILY) {
            return (new ConfigurationSsoOperations($this->store))->execute($request, $organization);
        }
        $repository = $this->scimRepository();

        return $this->store->complete($request, static function () use ($request, $repository, $organization): array {
            $target = $request['target'];
            if ($target !== null && ! $repository->revoke($organization->id, $target)) {
                throw new ConfigurationException('The SCIM token has already changed.', 409);
            }
            if ($request['operation'] === 'revoke' && $target !== null) {
                return ['id' => $target, 'secret' => null];
            }

            $name = $request['fields']['name'] ?? null;
            $days = $request['fields']['days'] ?? null;
            if (! is_string($name) || ! is_int($days)) {
                throw new ConfigurationException('The SCIM request is incomplete.', 422);
            }
            $issued = $repository->issue($organization->id, $name, $days * 86400);
            $uuid   = $issued['token']->uuid;
            if ($uuid === null || $uuid === '') {
                throw new ConfigurationException('The issued token identifier is unavailable.', 503);
            }

            return ['id' => $uuid, 'secret' => $issued['raw']];
        });
    }

    private function canView(string $actor, string $family, string $scope): bool
    {
        return match ($family) {
            self::SCIM, ConfigurationSsoOperations::FAMILY => in_array($scope, $this->access->organizationScopes($actor), true),
            ConfigurationOidcOperations::FAMILY            => $scope === '' && $this->access->allows($actor, ConfigurationAccess::OIDC_VIEW),
            default                                        => false,
        };
    }

    private function canManage(string $actor, string $family, string $scope): bool
    {
        $capability = match ($family) {
            ConfigurationOidcOperations::FAMILY => ConfigurationAccess::OIDC_MANAGE,
            ConfigurationSsoOperations::FAMILY  => ConfigurationAccess::SSO_MANAGE,
            default                             => ConfigurationAccess::SCIM_MANAGE,
        };

        return $this->canView($actor, $family, $scope) && $this->access->allows($actor, $capability);
    }

    private function canReview(string $actor, string $family, string $scope): bool
    {
        return $this->canView($actor, $family, $scope) && $this->access->allows($actor, ConfigurationAccess::INTEGRATION_APPROVE);
    }

    private function scimRepository(): ScimTokenRepository
    {
        $repository = service('scimTokenRepository');
        if ($repository::class !== ScimTokenRepository::class || ! $repository->usesConnection($this->store->connection())) {
            throw new ConfigurationException('SCIM changes require the bundled repository and a shared configuration database connection.', 503);
        }

        return $repository;
    }
}
