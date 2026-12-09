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

class CreateAuthConfigurationTables extends Migration
{
    /**
     * @var array{state: string, revisions: string, events: string}
     */
    private readonly array $tables;

    public function __construct(?Forge $forge = null)
    {
        $admin         = config(AuthAdmin::class);
        $this->DBGroup = $admin->DBGroup ?? config(Auth::class)->DBGroup;
        $this->tables  = $admin->tables;

        parent::__construct($forge);
    }

    public function up(): void
    {
        $attributes = $this->db->getPlatform() === 'MySQLi' ? ['ENGINE' => 'InnoDB'] : [];
        $id         = ['type' => 'varchar', 'constraint' => 32];
        $actor      = ['type' => 'varchar', 'constraint' => 36];
        $generation = ['type' => 'int', 'unsigned' => true];

        $this->forge->addField([
            'id'                 => $id,
            'base_generation'    => $generation,
            'applied_generation' => $generation + ['null' => true],
            'author'             => $actor,
            'approver'           => $actor + ['null' => true],
            'approved_at'        => ['type' => 'bigint', 'null' => true],
            'payload'            => ['type' => 'text'],
            'created_at'         => ['type' => 'datetime'],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('applied_generation');
        $this->forge->createTable($this->tables['revisions'], false, $attributes);

        $this->forge->addField([
            'id'          => ['type' => 'int', 'unsigned' => true],
            'generation'  => $generation,
            'revision_id' => $id + ['null' => true],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addForeignKey('revision_id', $this->tables['revisions'], 'id');
        $this->forge->createTable($this->tables['state'], false, $attributes);
        $this->db->table($this->tables['state'])->insert(['id' => 1, 'generation' => 0]);

        $this->forge->addField([
            'id'          => ['type' => 'int', 'unsigned' => true, 'auto_increment' => true],
            'revision_id' => $id,
            'actor'       => $actor,
            'operation'   => ['type' => 'varchar', 'constraint' => 16],
            'created_at'  => ['type' => 'datetime'],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addKey('revision_id');
        $this->forge->addForeignKey('revision_id', $this->tables['revisions'], 'id');
        $this->forge->createTable($this->tables['events'], false, $attributes);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->tables['events'], true);
        $this->forge->dropTable($this->tables['state'], true);
        $this->forge->dropTable($this->tables['revisions'], true);
    }
}
