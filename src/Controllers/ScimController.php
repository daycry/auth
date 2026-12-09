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
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\ScimToken;
use Daycry\Auth\Exceptions\ScimException;
use Daycry\Auth\Interfaces\ScimProvisionerInterface;
use Daycry\Auth\Services\ScimProvisioner;

/**
 * SCIM 2.0 service provider (RFC 7643 / RFC 7644) under `scim/v2`.
 *
 * Machine-to-machine: authenticated with an organization SCIM bearer token,
 * CSRF-exempt (add `scim/v2/*` to the CSRF `except` list) and throttled per
 * token (`AuthOrganizations::$scimRateLimit` per minute) and per client IP
 * for invalid tokens. Every endpoint 404s unless both
 * `AuthOrganizations::$enabled` and `$scimEnabled` are true.
 */
class ScimController extends BaseAuthController
{
    public const CONTENT_TYPE  = 'application/scim+json';
    public const SCHEMA_ERROR  = 'urn:ietf:params:scim:api:messages:2.0:Error';
    protected const MAX_BODY   = 1048576;
    protected const MAX_FAILED = 20;

    protected ?Organization $organization = null;
    protected ?ScimToken $token           = null;

    protected function getValidationRules(): array
    {
        return [];
    }

    /**
     * Whether SCIM is enabled.
     */
    protected function enabled(): bool
    {
        return (bool) (setting('AuthOrganizations.enabled') ?? false)
            && (bool) (setting('AuthOrganizations.scimEnabled') ?? false);
    }

    protected function provisioner(): ScimProvisionerInterface
    {
        $provisioner = service('scimProvisioner');

        return $this->token instanceof ScimToken ? $provisioner->forToken($this->token) : $provisioner;
    }

    public function serviceProviderConfig(): ResponseInterface
    {
        return $this->handle(static fn (): array => [
            'schemas'               => ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
            'documentationUri'      => 'https://github.com/daycry/auth/blob/master/docs/34-scim.md',
            'patch'                 => ['supported' => true],
            'bulk'                  => ['supported' => false, 'maxOperations' => 0, 'maxPayloadSize' => 0],
            'filter'                => ['supported' => true, 'maxResults' => max(1, (int) (setting('AuthOrganizations.scimMaxResults') ?? 100))],
            'changePassword'        => ['supported' => false],
            'sort'                  => ['supported' => false],
            'etag'                  => ['supported' => false],
            'authenticationSchemes' => [[
                'type'        => 'oauthbearertoken',
                'name'        => 'OAuth Bearer Token',
                'description' => 'Organization SCIM token sent as Authorization: Bearer <token>.',
                'primary'     => true,
            ]],
            'meta' => ['resourceType' => 'ServiceProviderConfig', 'location' => site_url('scim/v2/ServiceProviderConfig')],
        ]);
    }

    public function resourceTypes(?string $id = null): ResponseInterface
    {
        return $this->handle(static function () use ($id): array {
            $types = [
                'User'  => ['schemas' => ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'], 'id' => 'User', 'name' => 'User', 'endpoint' => '/Users', 'schema' => ScimProvisioner::SCHEMA_USER, 'meta' => ['resourceType' => 'ResourceType', 'location' => site_url('scim/v2/ResourceTypes/User')]],
                'Group' => ['schemas' => ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'], 'id' => 'Group', 'name' => 'Group', 'endpoint' => '/Groups', 'schema' => ScimProvisioner::SCHEMA_GROUP, 'meta' => ['resourceType' => 'ResourceType', 'location' => site_url('scim/v2/ResourceTypes/Group')]],
            ];

            if ($id !== null) {
                return $types[$id] ?? throw ScimException::notFound();
            }

            return ['schemas' => [ScimProvisioner::SCHEMA_LIST], 'totalResults' => 2, 'startIndex' => 1, 'itemsPerPage' => 2, 'Resources' => array_values($types)];
        });
    }

    public function schemas(?string $id = null): ResponseInterface
    {
        return $this->handle(function () use ($id): array {
            $schemas = [ScimProvisioner::SCHEMA_USER => $this->userSchema(), ScimProvisioner::SCHEMA_GROUP => $this->groupSchema()];

            if ($id !== null) {
                return $schemas[urldecode($id)] ?? throw ScimException::notFound();
            }

            return ['schemas' => [ScimProvisioner::SCHEMA_LIST], 'totalResults' => 2, 'startIndex' => 1, 'itemsPerPage' => 2, 'Resources' => array_values($schemas)];
        });
    }

    public function users(): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->listUsers(
            $this->organization,
            $this->queryString('filter'),
            (int) ($this->queryString('startIndex') ?? 1),
            (int) ($this->queryString('count') ?? (setting('AuthOrganizations.scimMaxResults') ?? 100)),
        ));
    }

    public function createUser(): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->createUser($this->organization, $this->body()), 201);
    }

    public function user(string $id): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->getUser($this->organization, $id));
    }

    public function replaceUser(string $id): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->replaceUser($this->organization, $id, $this->body()));
    }

    public function patchUser(string $id): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->patchUser($this->organization, $id, $this->body()));
    }

    public function deleteUser(string $id): ResponseInterface
    {
        return $this->handle(function () use ($id): ?array {
            $this->provisioner()->deleteUser($this->organization, $id);

            return null;
        }, 204);
    }

    public function groups(): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->listGroups(
            $this->organization,
            $this->queryString('filter'),
            (int) ($this->queryString('startIndex') ?? 1),
            (int) ($this->queryString('count') ?? (setting('AuthOrganizations.scimMaxResults') ?? 100)),
            ! $this->excludesMembers(),
        ));
    }

    public function group(string $id): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->getGroup($this->organization, $id, ! $this->excludesMembers()));
    }

    public function patchGroup(string $id): ResponseInterface
    {
        return $this->handle(fn (): array => $this->provisioner()->patchGroup($this->organization, $id, $this->body()));
    }

    /**
     * Authenticates, throttles and runs an endpoint, mapping protocol errors.
     *
     * @param callable(): (array<string, mixed>|null) $action
     */
    protected function handle(callable $action, int $status = 200): ResponseInterface
    {
        if (! $this->enabled()) {
            return $this->scimError(ScimException::notFound('Not found.'));
        }

        $denied = $this->authenticate();
        if ($denied !== null) {
            return $denied;
        }

        try {
            $result = $action();
        } catch (ScimException $e) {
            return $this->scimError($e);
        }

        if ($result === null) {
            return $this->response->setStatusCode($status)->setHeader('Cache-Control', 'no-store')->setBody('');
        }

        $response = $this->scim($result, $status);
        if ($status === 201 && isset($result['meta']['location'])) {
            $response->setHeader('Location', (string) $result['meta']['location']);
        }

        return $response;
    }

    /**
     * Resolves the organization from the bearer token, or returns the error.
     */
    protected function authenticate(): ?ResponseInterface
    {
        $header = $this->request->getHeaderLine('Authorization');
        $raw    = preg_match('/^Bearer\s+(\S{1,200})$/i', trim($header), $match) === 1 ? $match[1] : '';
        $token  = $raw === '' ? null : service('scimTokenRepository')->findUsable($raw);
        $org    = $token instanceof ScimToken ? service('organizationRepository')->findById($token->organization_id) : null;

        if (! $token instanceof ScimToken || ! $org instanceof Organization) {
            $throttler = service('throttler');
            if ($throttler->check('scim-fail-' . md5($this->request->getIPAddress()), self::MAX_FAILED, MINUTE) === false) {
                return $this->tooManyRequests(max(1, $throttler->getTokenTime()));
            }

            return $this->scimError(new ScimException('Invalid or missing bearer token.', 401))
                ->setHeader('WWW-Authenticate', 'Bearer realm="scim"');
        }

        $limit     = max(1, (int) (setting('AuthOrganizations.scimRateLimit') ?? 600));
        $throttler = service('throttler');
        if ($throttler->check('scim-token-' . $token->uuid, $limit, MINUTE) === false) {
            return $this->tooManyRequests(max(1, $throttler->getTokenTime()));
        }

        service('scimTokenRepository')->touch($token);
        $this->token        = $token;
        $this->organization = $org;

        return null;
    }

    /**
     * The JSON request body as an object.
     *
     * @return array<string, mixed>
     *
     * @throws ScimException
     */
    protected function body(): array
    {
        $raw = (string) $this->request->getBody();
        if ($raw === '' || strlen($raw) > self::MAX_BODY) {
            throw ScimException::invalidSyntax();
        }

        $data = json_decode($raw, true, 32);
        if (! is_array($data) || array_is_list($data)) {
            throw ScimException::invalidSyntax();
        }

        return $data;
    }

    protected function queryString(string $name): ?string
    {
        $value = $this->request->getGet($name);

        return is_string($value) ? $value : null;
    }

    protected function excludesMembers(): bool
    {
        $excluded = strtolower((string) $this->queryString('excludedAttributes'));

        return in_array('members', array_map(trim(...), explode(',', $excluded)), true);
    }

    /**
     * @param array<string, mixed> $data
     */
    protected function scim(array $data, int $status = 200): ResponseInterface
    {
        return $this->response
            ->setStatusCode($status)
            ->setHeader('Cache-Control', 'no-store')
            ->setContentType(self::CONTENT_TYPE, 'utf-8')
            ->setBody((string) json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    protected function scimError(ScimException $e): ResponseInterface
    {
        $body = ['schemas' => [self::SCHEMA_ERROR], 'status' => (string) $e->status(), 'detail' => $e->getMessage()];
        if ($e->scimType !== null) {
            $body['scimType'] = $e->scimType;
        }

        return $this->scim($body, $e->status());
    }

    protected function tooManyRequests(int $retryAfter): ResponseInterface
    {
        return $this->scimError(new ScimException('Too many requests.', 429))->setHeader('Retry-After', (string) $retryAfter);
    }

    /**
     * @return array<string, mixed>
     */
    protected function userSchema(): array
    {
        $string = static fn (string $name, string $mutability = 'readWrite', bool $required = false, string $uniqueness = 'none'): array => [
            'name'       => $name, 'type' => 'string', 'multiValued' => false, 'required' => $required, 'caseExact' => false,
            'mutability' => $mutability, 'returned' => 'default', 'uniqueness' => $uniqueness,
        ];

        return [
            'schemas'     => ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
            'id'          => ScimProvisioner::SCHEMA_USER,
            'name'        => 'User',
            'description' => 'Organization member. userName is the e-mail address.',
            'attributes'  => [
                $string('userName', 'readWrite', true, 'server'),
                $string('externalId'),
                $string('displayName'),
                ['name' => 'name', 'type' => 'complex', 'multiValued' => false, 'required' => false, 'mutability' => 'readWrite', 'returned' => 'default', 'subAttributes' => [
                    $string('formatted'), $string('givenName'), $string('familyName'), $string('middleName'), $string('honorificPrefix'), $string('honorificSuffix'),
                ]],
                ['name' => 'emails', 'type' => 'complex', 'multiValued' => true, 'required' => false, 'mutability' => 'readWrite', 'returned' => 'default', 'subAttributes' => [
                    $string('value'), $string('type'), ['name' => 'primary', 'type' => 'boolean', 'multiValued' => false, 'required' => false, 'mutability' => 'readWrite', 'returned' => 'default'],
                ]],
                ['name' => 'active', 'type' => 'boolean', 'multiValued' => false, 'required' => false, 'mutability' => 'readWrite', 'returned' => 'default'],
                ['name' => 'groups', 'type' => 'complex', 'multiValued' => true, 'required' => false, 'mutability' => 'readOnly', 'returned' => 'default', 'subAttributes' => [
                    $string('value', 'readOnly'), $string('display', 'readOnly'),
                ]],
            ],
            'meta' => ['resourceType' => 'Schema', 'location' => site_url('scim/v2/Schemas/' . ScimProvisioner::SCHEMA_USER)],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    protected function groupSchema(): array
    {
        return [
            'schemas'     => ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
            'id'          => ScimProvisioner::SCHEMA_GROUP,
            'name'        => 'Group',
            'description' => 'An organization role (owner excluded). Membership is the member role.',
            'attributes'  => [
                ['name' => 'displayName', 'type' => 'string', 'multiValued' => false, 'required' => true, 'mutability' => 'readOnly', 'returned' => 'default', 'uniqueness' => 'server'],
                ['name' => 'members', 'type' => 'complex', 'multiValued' => true, 'required' => false, 'mutability' => 'readWrite', 'returned' => 'default', 'subAttributes' => [
                    ['name' => 'value', 'type' => 'string', 'multiValued' => false, 'required' => false, 'mutability' => 'immutable', 'returned' => 'default'],
                    ['name' => 'display', 'type' => 'string', 'multiValued' => false, 'required' => false, 'mutability' => 'readOnly', 'returned' => 'default'],
                ]],
            ],
            'meta' => ['resourceType' => 'Schema', 'location' => site_url('scim/v2/Schemas/' . ScimProvisioner::SCHEMA_GROUP)],
        ];
    }
}
