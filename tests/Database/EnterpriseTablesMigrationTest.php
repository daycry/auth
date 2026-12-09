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

namespace Tests\Database;

use Daycry\Auth\Database\Migrations\CreateOrganizationsTables;
use Daycry\Auth\Database\Migrations\CreateScimTokensTable;
use Daycry\Auth\Database\Migrations\CreateSsoTables;
use Tests\Support\DatabaseTestCase;

/**
 * Organizations, SSO and SCIM migrations: schema, unique keys, reversibility.
 *
 * @internal
 */
final class EnterpriseTablesMigrationTest extends DatabaseTestCase
{
    /**
     * @param list<string> $fields
     */
    private function hasUniqueIndex(string $table, array $fields): bool
    {
        foreach ($this->db->getIndexData($table) as $index) {
            if ((array) $index->fields === $fields && in_array($index->type, ['UNIQUE', 'PRIMARY'], true)) {
                return true;
            }
        }

        return false;
    }

    private function exists(string $table): bool
    {
        return in_array($this->db->prefixTable($table), $this->db->listTables(false), true);
    }

    public function testTablesAndUniqueKeys(): void
    {
        $tables = config('Auth')->tables;

        foreach (['organizations', 'organization_users', 'organization_invitations', 'sso_connections', 'sso_domains', 'sso_replay', 'scim_tokens'] as $key) {
            $this->assertTrue($this->db->tableExists($tables[$key]), $key);
        }

        $this->assertTrue($this->hasUniqueIndex($tables['organizations'], ['slug']));
        $this->assertTrue($this->hasUniqueIndex($tables['organizations'], ['uuid']));
        $this->assertTrue($this->hasUniqueIndex($tables['organization_users'], ['organization_id', 'user_id']));
        $this->assertTrue($this->hasUniqueIndex($tables['organization_invitations'], ['token']));
        $this->assertTrue($this->hasUniqueIndex($tables['sso_domains'], ['domain']));
        $this->assertTrue($this->hasUniqueIndex($tables['sso_replay'], ['hash']));
        $this->assertTrue($this->hasUniqueIndex($tables['scim_tokens'], ['token']));

        foreach (['managed', 'managed_source', 'external_id', 'profile', 'status', 'role'] as $column) {
            $this->assertContains($column, $this->db->getFieldNames($tables['organization_users']));
        }
    }

    public function testDownReversesAndUpRecreates(): void
    {
        $tables     = config('Auth')->tables;
        $migrations = [new CreateScimTokensTable(), new CreateSsoTables(), new CreateOrganizationsTables()];

        foreach ($migrations as $migration) {
            $migration->down();
        }
        $this->db->resetDataCache();

        foreach (['organizations', 'organization_users', 'organization_invitations', 'sso_connections', 'sso_domains', 'sso_replay', 'scim_tokens'] as $key) {
            $this->assertFalse($this->exists($tables[$key]), $key);
        }

        foreach (array_reverse($migrations) as $migration) {
            $migration->up();
        }
        $this->db->resetDataCache();

        foreach (['organizations', 'organization_users', 'organization_invitations', 'sso_connections', 'sso_domains', 'sso_replay', 'scim_tokens'] as $key) {
            $this->assertTrue($this->exists($tables[$key]), $key);
        }
    }
}
