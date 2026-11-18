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
use Daycry\Auth\Config\Auth;

/**
 * Tamper-evident audit log (opt-in `AuthSecurity::$auditHashChain`).
 *
 * Adds `prev_hash` / `entry_hash` to the audit table and creates the
 * single-row chain head (`auth_audit_chain`) that serializes appends and
 * remembers the newest link, so tail truncation is detectable too. Existing
 * rows keep NULL hashes and are reported as pre-chain history by
 * `auth:audit verify`.
 */
class AddAuditHashChain extends Migration
{
    /**
     * @var array<string, string>
     */
    private array $tables;

    public function __construct(?Forge $forge = null)
    {
        $config = config(Auth::class);
        if ($config->DBGroup !== null) {
            $this->DBGroup = $config->DBGroup;
        }
        parent::__construct($forge);
        $this->tables = $config->tables;
    }

    public function up(): void
    {
        $this->forge->addColumn($this->tables['audit_logs'], [
            'prev_hash'  => ['type' => 'char', 'constraint' => 64, 'null' => true, 'default' => null],
            'entry_hash' => ['type' => 'char', 'constraint' => 64, 'null' => true, 'default' => null],
        ]);

        $head = $this->tables['audit_chain'] ?? 'auth_audit_chain';
        $this->forge->addField([
            'id'         => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'last_id'    => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'null' => true, 'default' => null],
            'last_hash'  => ['type' => 'char', 'constraint' => 64, 'null' => true, 'default' => null],
            'updated_at' => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->createTable($head, true);

        $this->db->table($head)->insert(['id' => 1, 'last_id' => null, 'last_hash' => null, 'updated_at' => null]);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->tables['audit_chain'] ?? 'auth_audit_chain', true);
        $this->forge->dropColumn($this->tables['audit_logs'], ['prev_hash', 'entry_hash']);
    }
}
