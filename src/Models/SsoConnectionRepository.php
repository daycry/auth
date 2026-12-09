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
use CodeIgniter\Database\Exceptions\DatabaseException as FrameworkDatabaseException;
use CodeIgniter\I18n\Time;
use Config\Database;
use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Interfaces\SsoConnectionRepositoryInterface;
use Daycry\Auth\Validation\SsoConnectionConfig;
use Throwable;

/**
 * Default SSO connection storage. The `config` column holds the settings as
 * base64(encrypter(JSON)); the `auth_sso_domains` table enforces domain
 * uniqueness with a UNIQUE key.
 */
class SsoConnectionRepository implements SsoConnectionRepositoryInterface
{
    public const AUDIT_CREATED = 'sso.connection_created';
    public const AUDIT_UPDATED = 'sso.connection_updated';
    public const AUDIT_DELETED = 'sso.connection_deleted';

    protected function connections(): SsoConnectionModel
    {
        /** @var SsoConnectionModel */
        return model(SsoConnectionModel::class);
    }

    protected function domainIndex(): SsoDomainModel
    {
        /** @var SsoDomainModel */
        return model(SsoDomainModel::class);
    }

    protected function replay(): SsoReplayModel
    {
        /** @var SsoReplayModel */
        return model(SsoReplayModel::class);
    }

    protected function db(): BaseConnection
    {
        /** @var BaseConnection */
        return Database::connect(setting('Auth.DBGroup'));
    }

    public function create(int $organizationId, string $protocol, string $name, array $domains, array $config, array $options = []): SsoConnection
    {
        $organization = model(OrganizationModel::class)->find($organizationId);
        if (! $organization instanceof Organization) {
            throw SsoException::invalidConfig('unknown organization');
        }

        $name    = $this->validName($name);
        $domains = SsoConnectionConfig::domains($domains);
        $config  = SsoConnectionConfig::normalize($protocol, $config);
        $this->assertDomainsFree($domains, null);

        $db = $this->db();
        $db->transException(true)->transStart();

        try {
            $id = (int) $this->connections()->insert([
                'organization_id'  => $organizationId,
                'protocol'         => $protocol,
                'name'             => $name,
                'domains'          => json_encode($domains),
                'config'           => $this->encrypt($config),
                'enabled'          => ! empty($options['enabled']) ? 1 : 0,
                'jit_provisioning' => ! empty($options['jit_provisioning']) ? 1 : 0,
                'enforce'          => ! empty($options['enforce']) ? 1 : 0,
                'default_role'     => $this->validRole($options['default_role'] ?? null),
            ]);
            $this->indexDomains($id, $domains);
            $db->transComplete();
        } catch (DatabaseException|FrameworkDatabaseException) {
            $db->transRollback();

            throw SsoException::invalidConfig('a domain is already used by another connection');
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }

        $connection = $this->connections()->find($id);
        if (! $connection instanceof SsoConnection) {
            throw SsoException::invalidConfig('the connection could not be read back');
        }
        service('auditLogger')->record(self::AUDIT_CREATED, null, ['organization' => $organization->uuid, 'connection' => $connection->uuid, 'protocol' => $protocol, 'domains' => $domains]);

        return $connection;
    }

    public function update(SsoConnection $connection, array $changes): SsoConnection
    {
        $data    = [];
        $domains = null;

        if (array_key_exists('name', $changes)) {
            $data['name'] = $this->validName((string) $changes['name']);
        }
        if (array_key_exists('domains', $changes)) {
            $domains = SsoConnectionConfig::domains((array) $changes['domains']);
            $this->assertDomainsFree($domains, $connection->id);
            $data['domains'] = json_encode($domains);
        }
        if (array_key_exists('config', $changes)) {
            $data['config'] = $this->encrypt(SsoConnectionConfig::normalize($connection->protocol, (array) $changes['config']));
        }

        foreach (['enabled', 'jit_provisioning', 'enforce'] as $flag) {
            if (array_key_exists($flag, $changes)) {
                $data[$flag] = (bool) $changes[$flag] ? 1 : 0;
            }
        }
        if (array_key_exists('default_role', $changes)) {
            $data['default_role'] = $this->validRole($changes['default_role']);
        }

        if ($data !== []) {
            $db = $this->db();
            $db->transException(true)->transStart();

            try {
                $this->connections()->update($connection->id, $data);
                if ($domains !== null) {
                    $this->domainIndex()->where('connection_id', $connection->id)->delete();
                    $this->indexDomains($connection->id, $domains);
                }
                $db->transComplete();
            } catch (DatabaseException|FrameworkDatabaseException) {
                $db->transRollback();

                throw SsoException::invalidConfig('a domain is already used by another connection');
            } catch (Throwable $e) {
                $db->transRollback();

                throw $e;
            }

            service('auditLogger')->record(self::AUDIT_UPDATED, null, ['connection' => $connection->uuid, 'fields' => array_keys($data)]);
        }

        $fresh = $this->connections()->find($connection->id);
        if (! $fresh instanceof SsoConnection) {
            throw SsoException::invalidConfig('the connection no longer exists');
        }

        return $fresh;
    }

    public function updateMetadata(SsoConnection $connection, ?string $name, ?bool $enabled): bool
    {
        $fields = [];
        if ($name !== null) {
            $fields['name'] = $this->validName($name);
        }
        if ($enabled !== null) {
            $fields['enabled'] = (int) $enabled;
        }
        if ($fields === []) {
            return false;
        }

        $model   = $this->connections();
        $updated = $model->where('organization_id', $connection->organization_id)
            ->where('enabled', (int) $connection->enabled)->where('name', $connection->name)
            ->where('config', $connection->config)->update($connection->id, $fields);
        if (! $updated || $model->builder()->db()->affectedRows() !== 1) {
            return false;
        }

        service('auditLogger')->record(self::AUDIT_UPDATED, null, ['connection' => $connection->uuid, 'fields' => array_keys($fields)]);

        return true;
    }

    public function usesConnection(BaseConnection $db): bool
    {
        return $this->connections()->builder()->db() === $db;
    }

    public function delete(SsoConnection $connection): void
    {
        $this->connections()->delete($connection->id);
        service('auditLogger')->record(self::AUDIT_DELETED, null, ['connection' => $connection->uuid]);
    }

    public function findByUuid(string $uuid): ?SsoConnection
    {
        if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $uuid) !== 1) {
            return null;
        }

        $connection = $this->connections()->where('uuid', strtolower($uuid))->first();

        return $connection instanceof SsoConnection && $this->organizationExists($connection) ? $connection : null;
    }

    public function findByDomain(string $domain): ?SsoConnection
    {
        $domain = strtolower(trim($domain));
        if ($domain === '' || strlen($domain) > 253) {
            return null;
        }

        $row = $this->domainIndex()->where('domain', $domain)->first();
        if (! is_array($row)) {
            return null;
        }

        $connection = $this->connections()->where('id', (int) $row['connection_id'])->first();

        return $connection instanceof SsoConnection && $this->organizationExists($connection) ? $connection : null;
    }

    public function forOrganization(int $organizationId): array
    {
        /** @var list<SsoConnection> */
        return $this->connections()->where('organization_id', $organizationId)->orderBy('id', 'ASC')->findAll(100);
    }

    public function config(SsoConnection $connection): array
    {
        try {
            $raw  = base64_decode((string) $connection->config, true);
            $json = $raw === false ? '' : service('encrypter')->decrypt($raw);
            $data = json_decode((string) $json, true, 32, JSON_THROW_ON_ERROR);
        } catch (Throwable $e) {
            throw SsoException::failed('the connection settings cannot be decrypted', $e);
        }

        return is_array($data) ? $data : throw SsoException::failed('the connection settings are not an object');
    }

    public function consume(SsoConnection $connection, string $identifier, int $expiresAt): bool
    {
        $hash = hash('sha256', $connection->id . '|' . $identifier);

        // The UNIQUE key on `hash` makes the second insert fail: with DBDebug
        // on it throws, with DBDebug off insert() returns false.
        try {
            $inserted = $this->replay()->insert([
                'connection_id' => $connection->id,
                'hash'          => $hash,
                'expires_at'    => Time::createFromTimestamp(max($expiresAt, time() + 60))->toDateTimeString(),
            ], false);
        } catch (DatabaseException|FrameworkDatabaseException) {
            return false;
        }

        return $inserted !== false;
    }

    public function purgeReplayCache(): int
    {
        $this->replay()->where('expires_at <', Time::now()->toDateTimeString())->delete();

        return $this->db()->affectedRows();
    }

    /**
     * @param list<string> $domains
     *
     * @throws SsoException
     */
    protected function assertDomainsFree(array $domains, ?int $connectionId): void
    {
        $query = $this->domainIndex()->whereIn('domain', $domains);
        if ($connectionId !== null) {
            $query->where('connection_id !=', $connectionId);
        }

        if ($query->countAllResults() > 0) {
            throw SsoException::invalidConfig('a domain is already used by another connection');
        }
    }

    /**
     * @param list<string> $domains
     */
    protected function indexDomains(int $connectionId, array $domains): void
    {
        foreach ($domains as $domain) {
            $this->domainIndex()->insert(['connection_id' => $connectionId, 'domain' => $domain]);
        }
    }

    /**
     * @param array<string, mixed> $config
     */
    protected function encrypt(array $config): string
    {
        return base64_encode(service('encrypter')->encrypt(json_encode($config, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)));
    }

    protected function validName(string $name): string
    {
        $name = trim($name);
        if ($name === '' || mb_strlen($name) > 255 || preg_match('/[\x00-\x1F\x7F]/u', $name) !== 0) {
            throw SsoException::invalidConfig('name');
        }

        return $name;
    }

    protected function validRole(mixed $role): ?string
    {
        if ($role === null || $role === '') {
            return null;
        }
        $role = strtolower(trim((string) $role));
        if ($role === 'owner' || preg_match('/^[a-z0-9_.-]{1,64}$/', $role) !== 1) {
            throw SsoException::invalidConfig('default_role');
        }

        return $role;
    }

    protected function organizationExists(SsoConnection $connection): bool
    {
        return model(OrganizationModel::class)->find($connection->organization_id) instanceof Organization;
    }
}
