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
 * SCIM 2.0 bearer tokens, each scoped to exactly one organization. Only the
 * SHA-256 hash of the token is stored.
 */
class CreateScimTokensTable extends Migration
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
            'id'              => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'uuid'            => ['type' => 'varchar', 'constraint' => 36, 'null' => true],
            'organization_id' => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'name'            => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
            'token'           => ['type' => 'char', 'constraint' => 64],
            'last_used_at'    => ['type' => 'datetime', 'null' => true, 'default' => null],
            'expires_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
            'revoked_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
            'created_at'      => ['type' => 'datetime', 'null' => false, 'default' => new RawSql('CURRENT_TIMESTAMP')],
            'updated_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('uuid');
        $this->forge->addUniqueKey('token');
        $this->forge->addKey('organization_id');
        $this->forge->addForeignKey('organization_id', $this->tables['organizations'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['scim_tokens'], false, $this->attributes);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->tables['scim_tokens'], true);
    }
}
