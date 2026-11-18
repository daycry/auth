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

namespace Daycry\Auth\Libraries\Ldap;

use Daycry\Auth\Config\AuthLdap;
use Daycry\Auth\Exceptions\LdapException;
use Daycry\Auth\Interfaces\LdapConnectionInterface;
use LDAP\Connection;

/**
 * `LdapConnectionInterface` over PHP's ext-ldap (suggested dependency).
 *
 * Plaintext is refused unless `AuthLdap::$allowInsecure`; certificates are
 * verified (`LDAP_OPT_X_TLS_REQUIRE_CERT = DEMAND`) unless
 * `AuthLdap::$verifyCertificate` is false.
 *
 * @codeCoverageIgnore Needs a live directory; the logic around it is tested with a fake connection.
 */
class ExtLdapConnection implements LdapConnectionInterface
{
    protected ?Connection $link = null;

    public function __construct(protected AuthLdap $config)
    {
    }

    /**
     * {@inheritDoc}
     */
    public function connect(): void
    {
        if (! function_exists('ldap_connect')) {
            throw LdapException::forMissingExtension();
        }

        $encryption = strtolower($this->config->encryption);

        if (! in_array($encryption, ['ldaps', 'starttls'], true) && ! $this->config->allowInsecure) {
            throw LdapException::forInsecureConnection();
        }

        $hosts = array_values(array_filter($this->config->hosts, static fn ($h): bool => is_string($h) && $h !== ''));

        if ($hosts === []) {
            throw LdapException::forConfiguration('no hosts');
        }

        $scheme = $encryption === 'ldaps' ? 'ldaps' : 'ldap';
        $uris   = implode(' ', array_map(fn (string $host): string => sprintf('%s://%s:%d', $scheme, $host, $this->config->port), $hosts));

        // TLS options must be global (null link) before the connection exists.
        if ($encryption !== 'none') {
            ldap_set_option(null, LDAP_OPT_X_TLS_REQUIRE_CERT, $this->config->verifyCertificate ? LDAP_OPT_X_TLS_DEMAND : LDAP_OPT_X_TLS_NEVER);

            if ($this->config->caCertFile !== null && $this->config->caCertFile !== '') {
                ldap_set_option(null, LDAP_OPT_X_TLS_CACERTFILE, $this->config->caCertFile);
            }
        }

        $link = ldap_connect($uris);

        if ($link === false) {
            throw LdapException::forConfiguration('cannot parse the server URI');
        }

        ldap_set_option($link, LDAP_OPT_PROTOCOL_VERSION, 3);
        ldap_set_option($link, LDAP_OPT_REFERRALS, 0);
        ldap_set_option($link, LDAP_OPT_NETWORK_TIMEOUT, max(1, $this->config->timeout));
        ldap_set_option($link, LDAP_OPT_TIMELIMIT, max(1, $this->config->timeout));

        if ($encryption === 'starttls' && ! @ldap_start_tls($link)) {
            throw LdapException::forDirectory('STARTTLS failed: ' . ldap_error($link));
        }

        $this->link = $link;
    }

    /**
     * {@inheritDoc}
     */
    public function bind(string $dn, string $password): bool
    {
        if ($password === '') {
            // An empty password is an unauthenticated (anonymous) bind that
            // many servers accept: never attempt it.
            return false;
        }

        $link = $this->link();

        if (@ldap_bind($link, $dn, $password)) {
            return true;
        }

        $errno = ldap_errno($link);

        // 49 = invalidCredentials; other codes are directory/network errors.
        if ($errno === 49) {
            return false;
        }

        throw LdapException::forDirectory('bind failed (' . $errno . ' ' . ldap_err2str($errno) . ')');
    }

    /**
     * {@inheritDoc}
     */
    public function search(string $baseDn, string $filter, array $attributes, int $sizeLimit = 2): array
    {
        $link   = $this->link();
        $result = @ldap_search($link, $baseDn, $filter, $attributes, 0, $sizeLimit, max(1, $this->config->timeout));

        if ($result === false) {
            $errno = ldap_errno($link);

            throw LdapException::forDirectory('search failed (' . $errno . ' ' . ldap_err2str($errno) . ')');
        }

        $raw = ldap_get_entries($link, $result);

        if ($raw === false) {
            return [];
        }

        $entries = [];

        for ($i = 0; $i < (int) $raw['count']; $i++) {
            $entry = ['dn' => (string) $raw[$i]['dn']];

            for ($j = 0; $j < (int) $raw[$i]['count']; $j++) {
                $name   = strtolower((string) $raw[$i][$j]);
                $values = $raw[$i][$name] ?? ['count' => 0];
                unset($values['count']);
                $entry[$name] = array_values(array_map('strval', $values));
            }

            $entries[] = $entry;
        }

        return $entries;
    }

    /**
     * {@inheritDoc}
     */
    public function close(): void
    {
        if ($this->link instanceof Connection) {
            @ldap_unbind($this->link);
        }

        $this->link = null;
    }

    protected function link(): Connection
    {
        if (! $this->link instanceof Connection) {
            throw LdapException::forDirectory('not connected');
        }

        return $this->link;
    }
}
