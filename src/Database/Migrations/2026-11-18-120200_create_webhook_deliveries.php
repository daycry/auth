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
 * Failed outbound webhook deliveries awaiting retry (`auth:webhooks retry`).
 * Successful first attempts are never stored.
 */
class CreateWebhookDeliveries extends Migration
{
    /**
     * @var array<string, string>
     */
    private array $tables;

    /**
     * @var array<string, string>
     */
    private readonly array $attributes;

    public function __construct(?Forge $forge = null)
    {
        $config = config(Auth::class);
        if ($config->DBGroup !== null) {
            $this->DBGroup = $config->DBGroup;
        }
        parent::__construct($forge);
        $this->tables     = $config->tables;
        $this->attributes = ($this->db->getPlatform() === 'MySQLi') ? ['ENGINE' => 'InnoDB'] : [];
    }

    public function up(): void
    {
        $this->forge->addField([
            'id'              => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'event_id'        => ['type' => 'char', 'constraint' => 36],
            'event_type'      => ['type' => 'varchar', 'constraint' => 64],
            'endpoint_url'    => ['type' => 'varchar', 'constraint' => 2048],
            'payload'         => ['type' => 'text'],
            'status'          => ['type' => 'varchar', 'constraint' => 16],
            'attempts'        => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'default' => 0],
            'last_status'     => ['type' => 'int', 'constraint' => 11, 'null' => true, 'default' => null],
            'last_error'      => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
            'next_attempt_at' => ['type' => 'datetime', 'null' => true, 'default' => null],
            'delivered_at'    => ['type' => 'datetime', 'null' => true, 'default' => null],
            'created_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
            'updated_at'      => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addKey(['status', 'next_attempt_at']);
        $this->forge->addKey(['status', 'updated_at']);
        $this->forge->addKey('event_id');
        $this->forge->createTable($this->tables['webhook_deliveries'] ?? 'auth_webhook_deliveries', false, $this->attributes);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->tables['webhook_deliveries'] ?? 'auth_webhook_deliveries', true);
    }
}
