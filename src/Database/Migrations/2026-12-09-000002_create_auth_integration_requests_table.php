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
use Daycry\Auth\Config\AuthAdmin;

class CreateAuthIntegrationRequestsTable extends Migration
{
    private readonly string $table;

    public function __construct(?Forge $forge = null)
    {
        $admin         = config(AuthAdmin::class);
        $this->DBGroup = $admin->DBGroup ?? config(Auth::class)->DBGroup;
        $this->table   = $admin->integrationRequestsTable;

        parent::__construct($forge);
    }

    public function up(): void
    {
        $uuid     = ['type' => 'varchar', 'constraint' => 36];
        $stamp    = ['type' => 'bigint'];
        $resource = ['type' => 'varchar', 'constraint' => 64];
        $this->forge->addField([
            'id'             => ['type' => 'varchar', 'constraint' => 32],
            'family'         => ['type' => 'varchar', 'constraint' => 8],
            'scope'          => $uuid,
            'operation'      => ['type' => 'varchar', 'constraint' => 16],
            'target'         => $resource + ['null' => true],
            'target_version' => $resource + ['null' => true],
            'payload'        => ['type' => 'text'],
            'author'         => $uuid,
            'created_at'     => $stamp,
            'approver'       => $uuid + ['null' => true],
            'approved_at'    => $stamp + ['null' => true],
            'completed_at'   => $stamp + ['null' => true],
            'result_id'      => $resource + ['null' => true],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addKey(['family', 'scope', 'created_at']);
        $attributes = $this->db->getPlatform() === 'MySQLi' ? ['ENGINE' => 'InnoDB'] : [];
        $this->forge->createTable($this->table, false, $attributes);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->table, true);
    }
}
