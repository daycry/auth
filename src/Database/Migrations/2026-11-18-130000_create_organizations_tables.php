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
 * Organizations (tenants), their memberships and pending invitations.
 */
class CreateOrganizationsTables extends Migration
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
            'id'         => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'uuid'       => ['type' => 'varchar', 'constraint' => 36, 'null' => true],
            'name'       => ['type' => 'varchar', 'constraint' => 255],
            'slug'       => ['type' => 'varchar', 'constraint' => 100],
            'settings'   => ['type' => 'text', 'null' => true, 'default' => null],
            'created_at' => ['type' => 'datetime', 'null' => false, 'default' => new RawSql('CURRENT_TIMESTAMP')],
            'updated_at' => ['type' => 'datetime', 'null' => true, 'default' => null],
            'deleted_at' => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('uuid');
        $this->forge->addUniqueKey('slug');
        $this->forge->createTable($this->tables['organizations'], false, $this->attributes);

        $this->forge->addField([
            'id'              => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'organization_id' => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'user_id'         => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'role'            => ['type' => 'varchar', 'constraint' => 64],
            'status'          => ['type' => 'varchar', 'constraint' => 16, 'default' => 'active'],
            'managed'         => ['type' => 'tinyint', 'constraint' => 1, 'null' => false, 'default' => 0],
            'managed_source'  => ['type' => 'varchar', 'constraint' => 16, 'null' => true, 'default' => null],
            'external_id'     => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
            'profile'         => ['type' => 'text', 'null' => true, 'default' => null],
            'created_at'      => ['type' => 'datetime', 'null' => false, 'default' => new RawSql('CURRENT_TIMESTAMP')],
            'updated_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey(['organization_id', 'user_id']);
        $this->forge->addKey(['user_id', 'status']);
        $this->forge->addKey(['organization_id', 'role']);
        $this->forge->addKey(['organization_id', 'external_id']);
        $this->forge->addForeignKey('organization_id', $this->tables['organizations'], 'id', '', 'CASCADE');
        $this->forge->addForeignKey('user_id', $this->tables['users'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['organization_users'], false, $this->attributes);

        $this->forge->addField([
            'id'              => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'uuid'            => ['type' => 'varchar', 'constraint' => 36, 'null' => true],
            'organization_id' => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'email'           => ['type' => 'varchar', 'constraint' => 255],
            'role'            => ['type' => 'varchar', 'constraint' => 64],
            'token'           => ['type' => 'char', 'constraint' => 64],
            'invited_by'      => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'null' => true, 'default' => null],
            'expires_at'      => ['type' => 'datetime', 'null' => false],
            'accepted_at'     => ['type' => 'datetime', 'null' => true, 'default' => null],
            'accepted_by'     => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'null' => true, 'default' => null],
            'revoked_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
            'created_at'      => ['type' => 'datetime', 'null' => false, 'default' => new RawSql('CURRENT_TIMESTAMP')],
            'updated_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('uuid');
        $this->forge->addUniqueKey('token');
        $this->forge->addKey(['organization_id', 'email']);
        $this->forge->addKey('email');
        $this->forge->addForeignKey('organization_id', $this->tables['organizations'], 'id', '', 'CASCADE');
        $this->forge->addForeignKey('invited_by', $this->tables['users'], 'id', '', 'SET NULL');
        $this->forge->addForeignKey('accepted_by', $this->tables['users'], 'id', '', 'SET NULL');
        $this->forge->createTable($this->tables['organization_invitations'], false, $this->attributes);
    }

    public function down(): void
    {
        $this->db->disableForeignKeyChecks();

        $this->forge->dropTable($this->tables['organization_invitations'], true);
        $this->forge->dropTable($this->tables['organization_users'], true);
        $this->forge->dropTable($this->tables['organizations'], true);

        $this->db->enableForeignKeyChecks();
    }
}
