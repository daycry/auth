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

namespace Tests\Support;

use CodeIgniter\Config\Services;
use Daycry\Auth\Config\AuthLdap;
use Daycry\Auth\Exceptions\LdapException;
use Daycry\Auth\Interfaces\LdapConnectionInterface;

/**
 * In-memory directory for LDAP tests. Entries are matched by a tiny
 * evaluator that understands `(attr=value)` terms of the configured filter
 * (enough to see the escaped login), and binds check a password table.
 */
final class FakeLdapConnection implements LdapConnectionInterface
{
    /**
     * @var array<string, array<string, list<string>>> DN => attributes (lowercase names)
     */
    public array $entries = [];

    /**
     * @var array<string, string> DN => password
     */
    public array $passwords = [];

    /**
     * @var list<array{0: string, 1: string}> Every bind (dn, password)
     */
    public array $binds = [];

    /**
     * @var list<string> Every search filter
     */
    public array $filters = [];

    public bool $connected = false;

    public function __construct(private readonly AuthLdap $config)
    {
    }

    /**
     * Installs a shared fake as `service('ldapConnection')` (shared and
     * non-shared calls both return it).
     */
    public static function install(AuthLdap $config): self
    {
        $fake = new self($config);
        Services::injectMock('ldapConnection', $fake);

        return $fake;
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    public function addEntry(string $dn, string $password, array $attributes): void
    {
        $this->entries[$dn]   = array_change_key_case($attributes, CASE_LOWER);
        $this->passwords[$dn] = $password;
    }

    public function connect(): void
    {
        if (! in_array(strtolower($this->config->encryption), ['ldaps', 'starttls'], true) && ! $this->config->allowInsecure) {
            throw LdapException::forInsecureConnection();
        }

        $this->connected = true;
    }

    public function bind(string $dn, string $password): bool
    {
        $this->binds[] = [$dn, $password];

        if ($password === '') {
            // A real server would accept this as an anonymous bind.
            return true;
        }

        if ($dn === $this->config->bindDn) {
            return $password === $this->config->bindPassword;
        }

        return isset($this->passwords[$dn]) && hash_equals($this->passwords[$dn], $password);
    }

    public function search(string $baseDn, string $filter, array $attributes, int $sizeLimit = 2): array
    {
        $this->filters[] = $filter;

        preg_match_all('/\(([A-Za-z]+)=([^()]*)\)/', $filter, $terms, PREG_SET_ORDER);

        $found = [];

        foreach ($this->entries as $dn => $entry) {
            foreach ($terms as [, $attribute, $value]) {
                $attribute = strtolower($attribute);

                if ($value === '*' || ! isset($entry[$attribute])) {
                    continue;
                }

                // Unescape RFC 4515 sequences before comparing.
                $plain = preg_replace_callback('/\\\\([0-9a-f]{2})/i', static fn (array $m): string => chr((int) hexdec($m[1])), $value);

                if (in_array(strtolower((string) $plain), array_map(strtolower(...), $entry[$attribute]), true)) {
                    $found[] = ['dn' => $dn] + $entry;

                    continue 2;
                }
            }
        }

        return array_slice($found, 0, $sizeLimit);
    }

    public function close(): void
    {
        $this->connected = false;
    }
}
