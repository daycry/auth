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

namespace Daycry\Auth\Entities;

/**
 * An enterprise SSO connection (SAML 2.0 or OIDC) of one organization.
 *
 * `config` holds the protocol settings encrypted with `service('encrypter')`;
 * read it through `service('ssoConnectionRepository')->config($connection)`.
 *
 * @property string|null $config           Encrypted JSON
 * @property string|null $default_role
 * @property bool        $enabled
 * @property bool        $enforce          Members of the domains must use SSO
 * @property int         $id
 * @property bool        $jit_provisioning
 * @property string      $name
 * @property int         $organization_id
 * @property string      $protocol         `saml` or `oidc`
 * @property string|null $uuid
 */
class SsoConnection extends Entity
{
    public const PROTOCOL_SAML = 'saml';
    public const PROTOCOL_OIDC = 'oidc';

    protected $casts = [
        'id'               => 'integer',
        'organization_id'  => 'integer',
        'enabled'          => 'int_bool',
        'jit_provisioning' => 'int_bool',
        'enforce'          => 'int_bool',
        'domains'          => '?json-array',
    ];
    protected $dates = ['created_at', 'updated_at'];

    /**
     * Verified e-mail domains (lowercase).
     *
     * @return list<string>
     */
    public function domainList(): array
    {
        $domains = $this->attributes['domains'] ?? null;
        $domains = is_string($domains) ? json_decode($domains, true) : $domains;

        return is_array($domains) ? array_values(array_map(strval(...), $domains)) : [];
    }

    /**
     * Whether the e-mail address belongs to one of the connection's domains.
     */
    public function ownsEmail(string $email): bool
    {
        $at = strrpos($email, '@');

        return $at !== false && in_array(strtolower(substr($email, $at + 1)), $this->domainList(), true);
    }

    /**
     * Public representation (no configuration secrets).
     *
     * @return array<string, mixed>
     */
    public function toPublicArray(): array
    {
        return [
            'id'               => $this->uuid,
            'protocol'         => $this->protocol,
            'name'             => $this->name,
            'domains'          => $this->domainList(),
            'enabled'          => (bool) $this->enabled,
            'jit_provisioning' => (bool) $this->jit_provisioning,
            'default_role'     => $this->default_role,
            'enforce'          => (bool) $this->enforce,
        ];
    }
}
