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
 * OpenID Connect provider storage: registered clients, single-use
 * authorization codes, rotating refresh tokens and per-user consents.
 *
 * Every secret (client secret, code, refresh token) is stored as a SHA-256
 * hash only. Table names come from `Config\Auth::$tables` (`oidc_*` keys).
 */
class CreateOidcProviderTables extends Migration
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
        /** @var Auth $config */
        $config = config('Auth');

        if ($config->DBGroup !== null) {
            $this->DBGroup = $config->DBGroup;
        }

        parent::__construct($forge);

        $this->tables = $config->tables + [
            'oidc_clients'             => 'auth_oidc_clients',
            'oidc_authorization_codes' => 'auth_oidc_authorization_codes',
            'oidc_refresh_tokens'      => 'auth_oidc_refresh_tokens',
            'oidc_consents'            => 'auth_oidc_consents',
        ];
        $this->attributes = ($this->db->getPlatform() === 'MySQLi') ? ['ENGINE' => 'InnoDB'] : [];
    }

    public function up(): void
    {
        // Registered relying parties.
        $this->forge->addField([
            'id'                         => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'client_id'                  => ['type' => 'varchar', 'constraint' => 64],
            'secret_hash'                => ['type' => 'varchar', 'constraint' => 64, 'null' => true, 'default' => null],
            'name'                       => ['type' => 'varchar', 'constraint' => 255],
            'redirect_uris'              => ['type' => 'text'],
            'post_logout_redirect_uris'  => ['type' => 'text', 'null' => true, 'default' => null],
            'allowed_scopes'             => ['type' => 'text'],
            'first_party'                => ['type' => 'tinyint', 'constraint' => 1, 'default' => 0],
            'token_endpoint_auth_method' => ['type' => 'varchar', 'constraint' => 32, 'default' => 'client_secret_basic'],
            'revoked_at'                 => ['type' => 'datetime', 'null' => true, 'default' => null],
            'created_at'                 => ['type' => 'datetime', 'null' => true, 'default' => null],
            'updated_at'                 => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('client_id');
        $this->forge->createTable($this->tables['oidc_clients'], false, $this->attributes);

        // Authorization codes (single use, short lived).
        $this->forge->addField([
            'id'               => ['type' => 'bigint', 'constraint' => 20, 'unsigned' => true, 'auto_increment' => true],
            'code_hash'        => ['type' => 'varchar', 'constraint' => 64],
            'oidc_client_id'   => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'user_id'          => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'redirect_uri'     => ['type' => 'text'],
            'scopes'           => ['type' => 'text'],
            'nonce'            => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
            'code_challenge'   => ['type' => 'varchar', 'constraint' => 128, 'null' => true, 'default' => null],
            'auth_time'        => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'null' => true, 'default' => null],
            'amr'              => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
            'refresh_family'   => ['type' => 'varchar', 'constraint' => 64, 'null' => true, 'default' => null],
            'access_token_jti' => ['type' => 'varchar', 'constraint' => 64, 'null' => true, 'default' => null],
            'expires_at'       => ['type' => 'datetime'],
            'used_at'          => ['type' => 'datetime', 'null' => true, 'default' => null],
            'created_at'       => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('code_hash');
        $this->forge->addKey('user_id');
        $this->forge->addKey('oidc_client_id');
        $this->forge->addKey('expires_at');
        $this->forge->addForeignKey('user_id', $this->tables['users'], 'id', '', 'CASCADE');
        $this->forge->addForeignKey('oidc_client_id', $this->tables['oidc_clients'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['oidc_authorization_codes'], false, $this->attributes);

        // Rotating refresh tokens grouped in families (one family per grant).
        $this->forge->addField([
            'id'                => ['type' => 'bigint', 'constraint' => 20, 'unsigned' => true, 'auto_increment' => true],
            'token_hash'        => ['type' => 'varchar', 'constraint' => 64],
            'family'            => ['type' => 'varchar', 'constraint' => 64],
            'oidc_client_id'    => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'user_id'           => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'scopes'            => ['type' => 'text'],
            'auth_time'         => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'null' => true, 'default' => null],
            'amr'               => ['type' => 'varchar', 'constraint' => 255, 'null' => true, 'default' => null],
            'expires_at'        => ['type' => 'datetime'],
            'family_expires_at' => ['type' => 'datetime'],
            'revoked_at'        => ['type' => 'datetime', 'null' => true, 'default' => null],
            'replaced_by'       => ['type' => 'bigint', 'constraint' => 20, 'unsigned' => true, 'null' => true, 'default' => null],
            'created_at'        => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addUniqueKey('token_hash');
        $this->forge->addKey('family');
        $this->forge->addKey(['user_id', 'oidc_client_id']);
        $this->forge->addKey('oidc_client_id');
        $this->forge->addKey('expires_at');
        $this->forge->addForeignKey('user_id', $this->tables['users'], 'id', '', 'CASCADE');
        $this->forge->addForeignKey('oidc_client_id', $this->tables['oidc_clients'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['oidc_refresh_tokens'], false, $this->attributes);

        // Consents a user granted to a client.
        $this->forge->addField([
            'id'             => ['type' => 'int', 'constraint' => 11, 'unsigned' => true, 'auto_increment' => true],
            'user_id'        => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'oidc_client_id' => ['type' => 'int', 'constraint' => 11, 'unsigned' => true],
            'scopes'         => ['type' => 'text'],
            'granted_at'     => ['type' => 'datetime'],
            'revoked_at'     => ['type' => 'datetime', 'null' => true, 'default' => null],
        ]);
        $this->forge->addPrimaryKey('id');
        $this->forge->addKey(['user_id', 'oidc_client_id']);
        $this->forge->addKey('oidc_client_id');
        $this->forge->addForeignKey('user_id', $this->tables['users'], 'id', '', 'CASCADE');
        $this->forge->addForeignKey('oidc_client_id', $this->tables['oidc_clients'], 'id', '', 'CASCADE');
        $this->forge->createTable($this->tables['oidc_consents'], false, $this->attributes);
    }

    public function down(): void
    {
        $this->forge->dropTable($this->tables['oidc_consents'], true);
        $this->forge->dropTable($this->tables['oidc_refresh_tokens'], true);
        $this->forge->dropTable($this->tables['oidc_authorization_codes'], true);
        $this->forge->dropTable($this->tables['oidc_clients'], true);
    }
}
