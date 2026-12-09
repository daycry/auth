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
 * Consent / terms acceptance history (Auth::$consentDocuments).
 *
 * One row per acceptance; withdrawal stamps `withdrawn_at` and keeps the row
 * as legal proof. Anonymisation nulls the network columns only.
 */
class CreateUserConsentsTable extends Migration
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
            'id'           => ['type' => 'bigint', 'constraint' => 20, 'unsigned' => true, 'auto_increment' => true],
            'user_id'      => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'document'     => ['type' => 'varchar', 'constraint' => 64],
            'version'      => ['type' => 'varchar', 'constraint' => 64],
            'accepted_at'  => ['type' => 'datetime', 'null' => false],
            'withdrawn_at' => ['type' => 'datetime', 'null' => true, 'default' => null],
            'ip_address'   => ['type' => 'varchar', 'constraint' => 45, 'null' => true, 'default' => null],
            'user_agent'   => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addKey(['user_id', 'document']);
        $this->forge->addForeignKey('user_id', $this->tables['users'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->consentTable(), false, $this->attributes);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->consentTable(), true);
    }

    private function consentTable(): string
    {
        return $this->tables['user_consents'] ?? 'auth_user_consents';
    }
}
