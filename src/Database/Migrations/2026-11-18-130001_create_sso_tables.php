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

namespace Daycry\Auth\Database\Migrations;

use CodeIgniter\Database\Forge;
use CodeIgniter\Database\Migration;
use CodeIgniter\Database\RawSql;
use Daycry\Auth\Config\Auth;

/**
 * Enterprise SSO connections (SAML 2.0 / OIDC) per organization, the verified
 * domain index (unique across connections) and the assertion replay cache.
 */
class CreateSsoTables extends Migration
{
    private array $tables;
    private readonly array $attributes;

    public function __construct(?Forge $forge = null)
    {
        /** @var Auth $authConfig */
        $authConfig = config('Auth');

        if ($authConfig->DBGroup !== null) {
            $this->DBGroup = $authConfig->DBGroup;
        }

        parent::__construct($forge);

        $this->tables     = $authConfig->tables;
        $this->attributes = ($this->db->getPlatform() === 'MySQLi') ? ['ENGINE' => 'InnoDB'] : [];
    }

    public function up(): void
    {
        $this->forge->addField([
            'id'               => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'uuid'             => ['type' => 'varchar', 'constraint' => 36, 'null' => true],
            'organization_id'  => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'protocol'         => ['type' => 'varchar', 'constraint' => 8],
            'name'             => ['type' => 'varchar', 'constraint' => 255],
            'domains'          => ['type' => 'text', 'null' => true, 'default' => null],
            'config'           => ['type' => 'text', 'null' => true, 'default' => null],
            'enabled'          => ['type' => 'tinyint', 'constraint' => 1, 'null' => false, 'default' => 0],
            'jit_provisioning' => ['type' => 'tinyint', 'constraint' => 1, 'null' => false, 'default' => 0],
            'default_role'     => ['type' => 'varchar', 'constraint' => 64, 'null' => true, 'default' => null],
            'enforce'          => ['type' => 'tinyint', 'constraint' => 1, 'null' => false, 'default' => 0],
            'created_at'       => ['type' => 'datetime', 'null' => false, 'default' => new RawSql('CURRENT_TIMESTAMP')],
            'updated_at'       => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('uuid');
        $this->forge->addKey('organization_id');
        $this->forge->addForeignKey('organization_id', $this->tables['organizations'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['sso_connections'], false, $this->attributes);

        // One row per verified domain: the UNIQUE key makes a domain belong to
        // at most one connection (the `domains` JSON column mirrors it).
        $this->forge->addField([
            'id'            => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'connection_id' => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'domain'        => ['type' => 'varchar', 'constraint' => 255],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('domain');
        $this->forge->addKey('connection_id');
        $this->forge->addForeignKey('connection_id', $this->tables['sso_connections'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['sso_domains'], false, $this->attributes);

        // Consumed SAML assertion ids / OIDC token ids (SHA-256), kept until
        // they would have expired anyway. The UNIQUE key makes a replay fail.
        $this->forge->addField([
            'id'            => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'connection_id' => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'hash'          => ['type' => 'char', 'constraint' => 64],
            'expires_at'    => ['type' => 'datetime', 'null' => false],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('hash');
        $this->forge->addKey('expires_at');
        $this->forge->addForeignKey('connection_id', $this->tables['sso_connections'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['sso_replay'], false, $this->attributes);
    }

    public function down(): void
    {
        $this->db->disableForeignKeyChecks();

        $this->forge->dropTable($this->tables['sso_replay'], true);
        $this->forge->dropTable($this->tables['sso_domains'], true);
        $this->forge->dropTable($this->tables['sso_connections'], true);

        $this->db->enableForeignKeyChecks();
    }
}
