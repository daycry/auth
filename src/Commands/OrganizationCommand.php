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

namespace Daycry\Auth\Commands;

use CodeIgniter\CLI\CLI;
use Daycry\Auth\Authorization\OrganizationRoles;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\OrganizationException;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Daycry\Auth\Models\OrganizationModel;
use Throwable;

/**
 * Organization administration from the command line.
 *
 * Usage:
 *   php spark auth:org create "Acme Inc" [--slug acme] [-e owner@example.com]
 *   php spark auth:org list
 *   php spark auth:org add-user <org> -e user@example.com [--role member]
 *   php spark auth:org remove-user <org> -e user@example.com
 *   php spark auth:org set-role <org> <role> -e user@example.com
 *   php spark auth:org scim-token <org> [--name "Okta"]
 *   php spark auth:org scim-tokens <org>
 *   php spark auth:org scim-revoke <org> <token-id>
 *
 * `<org>` is the organization uuid or slug. The CLI acts as a trusted system
 * actor: it may grant or remove the owner role, but never removes, demotes or
 * suspends the last owner.
 */
class OrganizationCommand extends BaseCommand
{
    /**
     * @var string
     */
    protected $name = 'auth:org';

    /**
     * @var string
     */
    protected $description = 'Manage organizations, their members and SCIM tokens.';

    /**
     * @var string
     */
    protected $usage = <<<'EOL'
        auth:org create "<name>" [--slug <slug>] [-e <owner email>]
        auth:org list
        auth:org add-user <org> -e <email> [--role <role>]
        auth:org remove-user <org> -e <email>
        auth:org set-role <org> <role> -e <email>
        auth:org scim-token <org> [--name <label>]
        auth:org scim-tokens <org>
        auth:org scim-revoke <org> <token-id>
        EOL;

    /**
     * @var array<string, string>
     */
    protected $arguments = [
        'action' => 'create | list | add-user | remove-user | set-role | scim-token | scim-tokens | scim-revoke',
    ];

    /**
     * @var array<string, string>
     */
    protected $options = [
        '-e'     => 'User e-mail.',
        '-i'     => 'User id (alternative to -e).',
        '--slug' => 'Organization slug (create).',
        '--role' => 'Organization role (add-user; default: the configured default role).',
        '--name' => 'Label of a SCIM token.',
    ];

    public function run(array $params): int
    {
        if (! (bool) (setting('AuthOrganizations.enabled') ?? false)) {
            $this->error('Organizations are disabled (AuthOrganizations::$enabled).');

            return 1;
        }

        $action = (string) ($params[0] ?? '');

        try {
            return match ($action) {
                'create'      => $this->create($params),
                'list'        => $this->listOrganizations(),
                'add-user'    => $this->addUser($params),
                'remove-user' => $this->removeUser($params),
                'set-role'    => $this->setRole($params),
                'scim-token'  => $this->scimToken($params),
                'scim-tokens' => $this->scimTokens($params),
                'scim-revoke' => $this->scimRevoke($params),
                default       => $this->unsupported(),
            };
        } catch (OrganizationException $e) {
            $this->error($e->getMessage());

            return 1;
        } catch (Throwable $e) {
            $this->error('Operation failed: ' . $e->getMessage());

            return 1;
        }
    }

    protected function repository(): OrganizationRepositoryInterface
    {
        return service('organizationRepository');
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function create(array $params): int
    {
        $name = trim((string) ($params[1] ?? ''));
        if ($name === '') {
            $this->error('Usage: auth:org create "<name>" [--slug <slug>] [-e <owner email>]');

            return 1;
        }

        $owner = null;
        if (isset($params['e']) || isset($params['i'])) {
            $owner = $this->resolveTargetUser($params);
            if (! $owner instanceof User) {
                return 1;
            }
        }

        $organization = $this->repository()->create(['name' => $name, 'slug' => $params['slug'] ?? null], $owner);
        $this->write('Organization created: ' . $organization->name . ' (slug: ' . $organization->slug . ', id: ' . $organization->uuid . ')', 'green');

        return 0;
    }

    private function listOrganizations(): int
    {
        /** @var OrganizationModel $model */
        $model = model(OrganizationModel::class);
        $rows  = [];

        foreach ($model->orderBy('name', 'ASC')->findAll(500) as $organization) {
            $rows[] = [$organization->uuid, $organization->slug, $organization->name, (string) $this->repository()->countMembers($organization->id)];
        }

        if ($rows === []) {
            $this->write('No organizations.');

            return 0;
        }

        CLI::table($rows, ['Id', 'Slug', 'Name', 'Members']);

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function addUser(array $params): int
    {
        [$organization, $user] = $this->target($params);
        if (! $organization instanceof Organization || ! $user instanceof User) {
            return 1;
        }

        $role = (string) ($params['role'] ?? (new OrganizationRoles())->defaultRole());
        $this->repository()->addMember($organization->id, (int) $user->id, $role);
        $this->write('User ' . $user->id . ' added to ' . $organization->slug . ' as ' . strtolower($role) . '.', 'green');

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function removeUser(array $params): int
    {
        [$organization, $user] = $this->target($params);
        if (! $organization instanceof Organization || ! $user instanceof User) {
            return 1;
        }

        $this->repository()->removeMember($organization->id, (int) $user->id);
        $this->write('User ' . $user->id . ' removed from ' . $organization->slug . '.', 'green');

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function setRole(array $params): int
    {
        $role = (string) ($params[2] ?? '');
        if ($role === '') {
            $this->error('Usage: auth:org set-role <org> <role> -e <email>');

            return 1;
        }

        [$organization, $user] = $this->target($params);
        if (! $organization instanceof Organization || ! $user instanceof User) {
            return 1;
        }

        $membership = $this->repository()->setRole($organization->id, (int) $user->id, $role);
        $this->write('User ' . $user->id . ' is now ' . $membership->role . ' in ' . $organization->slug . '.', 'green');

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function scimToken(array $params): int
    {
        $organization = $this->organization($params);
        if (! $organization instanceof Organization) {
            return 1;
        }

        ['token' => $token, 'raw' => $raw] = service('scimTokenRepository')->issue($organization->id, isset($params['name']) ? (string) $params['name'] : null);

        $this->write('SCIM token for ' . $organization->slug . ' (id ' . $token->uuid . '). It is shown only once:', 'yellow');
        $this->write($raw, 'green');
        $this->write('SCIM base URL: ' . rtrim(site_url('scim/v2'), '/'));

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function scimTokens(array $params): int
    {
        $organization = $this->organization($params);
        if (! $organization instanceof Organization) {
            return 1;
        }

        $rows = [];

        foreach (service('scimTokenRepository')->forOrganization($organization->id) as $token) {
            $rows[] = [(string) $token->uuid, (string) ($token->name ?? ''), (string) ($token->created_at ?? ''), (string) ($token->last_used_at ?? ''), $token->revoked_at === null ? 'active' : 'revoked'];
        }

        if ($rows === []) {
            $this->write('No SCIM tokens.');

            return 0;
        }

        CLI::table($rows, ['Id', 'Name', 'Created', 'Last used', 'Status']);

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function scimRevoke(array $params): int
    {
        $organization = $this->organization($params);
        $uuid         = (string) ($params[2] ?? '');
        if (! $organization instanceof Organization) {
            return 1;
        }
        if (! service('scimTokenRepository')->revoke($organization->id, $uuid)) {
            $this->error('SCIM token not found.');

            return 1;
        }

        $this->write('SCIM token revoked.', 'green');

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function organization(array $params): ?Organization
    {
        $identifier   = (string) ($params[1] ?? '');
        $organization = $identifier === '' ? null : $this->repository()->findByIdentifier($identifier);
        if (! $organization instanceof Organization) {
            $this->error('Organization not found.');

            return null;
        }

        return $organization;
    }

    /**
     * @param array<int|string, string|null> $params
     *
     * @return array{0: Organization|null, 1: User|null}
     */
    private function target(array $params): array
    {
        $organization = $this->organization($params);
        if (! $organization instanceof Organization) {
            return [null, null];
        }

        return [$organization, $this->resolveTargetUser($params)];
    }

    private function unsupported(): int
    {
        $this->error('Unsupported action. Supported: create, list, add-user, remove-user, set-role, scim-token, scim-tokens, scim-revoke.');

        return 1;
    }
}
