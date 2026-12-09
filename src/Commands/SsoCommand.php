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
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Interfaces\SsoConnectionRepositoryInterface;
use Throwable;

/**
 * Enterprise SSO connection administration.
 *
 * Usage:
 *   php spark auth:sso create <org> --protocol oidc|saml --name "Okta" --domains acme.com,acme.io --config settings.json [--enabled] [--jit] [--enforce] [--role member]
 *   php spark auth:sso list <org>
 *   php spark auth:sso set <connection-id> [--name ...] [--domains ...] [--config file] [--role ...] [--enabled on|off] [--jit on|off] [--enforce on|off]
 *   php spark auth:sso delete <connection-id>
 *   php spark auth:sso purge
 *
 * Settings (including client secrets and keys) are read from a JSON file so
 * they never appear in the shell history; they are stored encrypted. Only the
 * operator running this command can assign e-mail domains to a connection.
 */
class SsoCommand extends BaseCommand
{
    /**
     * @var string
     */
    protected $name = 'auth:sso';

    /**
     * @var string
     */
    protected $description = 'Manage enterprise SSO (SAML 2.0 / OIDC) connections of organizations.';

    /**
     * @var string
     */
    protected $usage = <<<'EOL'
        auth:sso create <org> --protocol oidc|saml --name <name> --domains <a.com,b.com> --config <settings.json> [--enabled] [--jit] [--enforce] [--role <role>]
        auth:sso list <org>
        auth:sso set <connection-id> [--name <name>] [--domains <list>] [--config <file>] [--role <role>] [--enabled on|off] [--jit on|off] [--enforce on|off]
        auth:sso delete <connection-id>
        auth:sso purge
        EOL;

    /**
     * @var array<string, string>
     */
    protected $arguments = [
        'action' => 'create | list | set | delete | purge',
    ];

    /**
     * @var array<string, string>
     */
    protected $options = [
        '--protocol' => 'oidc or saml (create).',
        '--name'     => 'Display name of the connection.',
        '--domains'  => 'Comma-separated verified e-mail domains (unique across connections).',
        '--config'   => 'Path to a JSON file with the protocol settings.',
        '--enabled'  => 'Enable the connection (create: flag; set: on|off).',
        '--jit'      => 'Just-in-time provisioning (create: flag; set: on|off).',
        '--enforce'  => 'Refuse password sign-in for the domains (create: flag; set: on|off).',
        '--role'     => 'Organization role of new members (default: the organization default).',
    ];

    public function run(array $params): int
    {
        if (! (bool) (setting('AuthOrganizations.enabled') ?? false)) {
            $this->error('Organizations are disabled (AuthOrganizations::$enabled).');

            return 1;
        }

        try {
            return match ((string) ($params[0] ?? '')) {
                'create' => $this->create($params),
                'list'   => $this->listConnections($params),
                'set'    => $this->set($params),
                'delete' => $this->delete($params),
                'purge'  => $this->purge(),
                default  => $this->unsupported(),
            };
        } catch (SsoException $e) {
            $this->error($e->getMessage());

            return 1;
        } catch (Throwable $e) {
            $this->error('Operation failed: ' . $e->getMessage());

            return 1;
        }
    }

    protected function repository(): SsoConnectionRepositoryInterface
    {
        return service('ssoConnectionRepository');
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function create(array $params): int
    {
        $organization = service('organizationRepository')->findByIdentifier((string) ($params[1] ?? ''));
        if (! $organization instanceof Organization) {
            $this->error('Organization not found.');

            return 1;
        }

        $connection = $this->repository()->create(
            $organization->id,
            strtolower((string) ($params['protocol'] ?? '')),
            (string) ($params['name'] ?? ''),
            $this->domains($params),
            $this->readConfig($params),
            [
                'enabled'          => array_key_exists('enabled', $params),
                'jit_provisioning' => array_key_exists('jit', $params),
                'enforce'          => array_key_exists('enforce', $params),
                'default_role'     => $params['role'] ?? null,
            ],
        );

        $this->write('SSO connection created: ' . $connection->uuid . ' (' . $connection->protocol . ', ' . ($connection->enabled ? 'enabled' : 'disabled') . ')', 'green');
        $this->describeUrls($connection);

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function listConnections(array $params): int
    {
        $organization = service('organizationRepository')->findByIdentifier((string) ($params[1] ?? ''));
        if (! $organization instanceof Organization) {
            $this->error('Organization not found.');

            return 1;
        }

        $rows = [];

        foreach ($this->repository()->forOrganization($organization->id) as $connection) {
            $rows[] = [
                (string) $connection->uuid,
                $connection->protocol,
                $connection->name,
                implode(', ', $connection->domainList()),
                $connection->enabled ? 'yes' : 'no',
                $connection->jit_provisioning ? 'yes' : 'no',
                $connection->enforce ? 'yes' : 'no',
            ];
        }

        if ($rows === []) {
            $this->write('No SSO connections.');

            return 0;
        }

        CLI::table($rows, ['Id', 'Protocol', 'Name', 'Domains', 'Enabled', 'JIT', 'Enforce']);

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function set(array $params): int
    {
        $connection = $this->repository()->findByUuid((string) ($params[1] ?? ''));
        if (! $connection instanceof SsoConnection) {
            $this->error('SSO connection not found.');

            return 1;
        }

        $changes = [];
        if (isset($params['name'])) {
            $changes['name'] = $params['name'];
        }
        if (isset($params['domains'])) {
            $changes['domains'] = $this->domains($params);
        }
        if (isset($params['config'])) {
            $changes['config'] = $this->readConfig($params);
        }
        if (array_key_exists('role', $params)) {
            $changes['default_role'] = $params['role'];
        }

        foreach (['enabled' => 'enabled', 'jit' => 'jit_provisioning', 'enforce' => 'enforce'] as $option => $field) {
            if (isset($params[$option])) {
                $value = strtolower((string) $params[$option]);
                if (! in_array($value, ['on', 'off'], true)) {
                    $this->error('--' . $option . ' expects on or off.');

                    return 1;
                }
                $changes[$field] = $value === 'on';
            }
        }

        $connection = $this->repository()->update($connection, $changes);
        $this->write('SSO connection updated: ' . $connection->uuid, 'green');

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     */
    private function delete(array $params): int
    {
        $connection = $this->repository()->findByUuid((string) ($params[1] ?? ''));
        if (! $connection instanceof SsoConnection) {
            $this->error('SSO connection not found.');

            return 1;
        }

        $this->repository()->delete($connection);
        $this->write('SSO connection deleted.', 'green');

        return 0;
    }

    private function purge(): int
    {
        $this->write('Expired SSO replay records removed: ' . $this->repository()->purgeReplayCache(), 'green');

        return 0;
    }

    /**
     * @param array<int|string, string|null> $params
     *
     * @return list<string>
     */
    private function domains(array $params): array
    {
        return array_values(array_filter(array_map(trim(...), explode(',', (string) ($params['domains'] ?? '')))));
    }

    /**
     * @param array<int|string, string|null> $params
     *
     * @return array<string, mixed>
     *
     * @throws SsoException
     */
    private function readConfig(array $params): array
    {
        $path = (string) ($params['config'] ?? '');
        if ($path === '' || ! is_file($path) || ! is_readable($path) || filesize($path) > 65536) {
            throw SsoException::invalidConfig('--config must point to a readable JSON file');
        }

        $data = json_decode((string) file_get_contents($path), true, 32);
        if (! is_array($data)) {
            throw SsoException::invalidConfig('--config is not a JSON object');
        }

        return $data;
    }

    private function describeUrls(SsoConnection $connection): void
    {
        if ($connection->protocol === SsoConnection::PROTOCOL_OIDC) {
            $this->write('Redirect URI: ' . site_url('sso/oidc/' . $connection->uuid . '/callback'));

            return;
        }

        $this->write('ACS URL:      ' . site_url('sso/saml/' . $connection->uuid . '/acs'));
        $this->write('SP metadata:  ' . site_url('sso/saml/' . $connection->uuid . '/metadata'));
    }

    private function unsupported(): int
    {
        $this->error('Unsupported action. Supported: create, list, set, delete, purge.');

        return 1;
    }
}
