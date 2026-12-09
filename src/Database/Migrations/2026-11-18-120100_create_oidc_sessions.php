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
 * RP-side OpenID Connect sessions (OIDC Back-Channel Logout 1.0).
 *
 * One row per local session established through a provider with
 * `backchannelLogout` enabled. The browser session holds a random key whose
 * SHA-256 is `session_key`, so the row survives session-id regeneration. A
 * verified logout token sets `logged_out_at` and the next request of that
 * session is signed out.
 */
class CreateOidcSessions extends Migration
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
            'id'                  => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'user_id'             => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'provider'            => ['type' => 'varchar', 'constraint' => 64],
            'sub'                 => ['type' => 'varchar', 'constraint' => 255],
            'sid'                 => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
            'session_key'         => ['type' => 'char', 'constraint' => 64],
            'device_session_uuid' => ['type' => 'varchar', 'constraint' => 36, 'null' => true, 'default' => null],
            'created_at'          => ['type' => 'datetime', 'null' => true, 'default' => null],
            'logged_out_at'       => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('session_key');
        $this->forge->addKey(['provider', 'sid']);
        $this->forge->addKey(['provider', 'sub']);
        $this->forge->addKey('user_id');
        $this->forge->addForeignKey('user_id', $this->tables['users'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['oidc_sessions'] ?? 'auth_oidc_sessions', false, $this->attributes);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->tables['oidc_sessions'] ?? 'auth_oidc_sessions', true);
    }
}
