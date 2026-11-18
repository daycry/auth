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

namespace Daycry\Auth\Libraries\Webhooks;

use InvalidArgumentException;

/**
 * SSRF guard for webhook destinations.
 *
 * Accepts `https` (or `http` when allowed) URLs without user-info whose host
 * resolves exclusively to public addresses, and returns the vetted address
 * so the transport can pin the connection to it (no DNS rebinding window).
 */
class WebhookUrlGuard
{
    /**
     * Non-public IPv4 ranges.
     */
    public const BLOCKED_V4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
        '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    ];

    /**
     * Non-public IPv6 ranges (IPv4-embedding prefixes are unwrapped first).
     */
    public const BLOCKED_V6 = [
        '::/96', '100::/64', '2001::/23', '2001:db8::/32', '3fff::/20', 'fc00::/7',
        'fe80::/10', 'fec0::/10', 'ff00::/8',
    ];

    /**
     * Validates a destination.
     *
     * @return array{host: string, port: int, ip: string}
     *
     * @throws InvalidArgumentException When the destination is refused.
     */
    public function check(string $url, bool $allowHttp = false, bool $allowPrivateNetworks = false): array
    {
        $parts = strlen($url) > 2048 ? false : parse_url($url);
        if ($parts === false || ! isset($parts['scheme'], $parts['host']) || $parts['host'] === '') {
            throw new InvalidArgumentException('malformed URL');
        }

        $scheme = strtolower($parts['scheme']);
        if ($scheme !== 'https' && ! ($scheme === 'http' && $allowHttp)) {
            throw new InvalidArgumentException('scheme not allowed');
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new InvalidArgumentException('credentials in URL');
        }

        $host = strtolower(trim($parts['host'], '[]'));
        $port = (int) ($parts['port'] ?? ($scheme === 'https' ? 443 : 80));
        $ips  = filter_var($host, FILTER_VALIDATE_IP) !== false ? [$host] : $this->resolve($host);

        if ($ips === []) {
            throw new InvalidArgumentException('host does not resolve');
        }

        if (! $allowPrivateNetworks) {
            foreach ($ips as $ip) {
                if (! $this->isPublic($ip)) {
                    throw new InvalidArgumentException('non-public address');
                }
            }
        }

        return ['host' => $host, 'port' => $port, 'ip' => $ips[0]];
    }

    /**
     * Whether an address is publicly routable.
     */
    public function isPublic(string $ip): bool
    {
        $binary = @inet_pton($ip);
        if ($binary === false) {
            return false;
        }

        if (strlen($binary) === 16) {
            // IPv4-mapped, NAT64 and 6to4 addresses carry an IPv4 destination.
            foreach (['::ffff:0:0/96' => 12, '64:ff9b::/96' => 12, '64:ff9b:1::/48' => 12, '2002::/16' => 2] as $prefix => $offset) {
                if ($this->inRange($binary, $prefix)) {
                    $v4 = inet_ntop(substr($binary, $offset, 4));

                    return is_string($v4) && $this->isPublic($v4);
                }
            }

            foreach (self::BLOCKED_V6 as $range) {
                if ($this->inRange($binary, $range)) {
                    return false;
                }
            }

            return true;
        }

        foreach (self::BLOCKED_V4 as $range) {
            if ($this->inRange($binary, $range)) {
                return false;
            }
        }

        return true;
    }

    /**
     * A and AAAA records of a host name.
     *
     * @return list<string>
     */
    protected function resolve(string $host): array
    {
        if (preg_match('/^[a-z0-9.-]{1,253}$/', $host) !== 1) {
            return [];
        }

        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        $ips     = [];

        foreach (is_array($records) ? $records : [] as $record) {
            $ip = $record['ip'] ?? $record['ipv6'] ?? null;
            if (is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                $ips[] = $ip;
            }
        }

        if ($ips === []) {
            $fallback = @gethostbynamel($host);
            $ips      = is_array($fallback) ? $fallback : [];
        }

        return array_values(array_unique($ips));
    }

    /**
     * CIDR membership on packed addresses of the same family.
     */
    private function inRange(string $binary, string $cidr): bool
    {
        [$network, $bits] = explode('/', $cidr);
        $prefix           = @inet_pton($network);

        if ($prefix === false || strlen($prefix) !== strlen($binary)) {
            return false;
        }

        $bits  = (int) $bits;
        $bytes = intdiv($bits, 8);
        if (substr($binary, 0, $bytes) !== substr($prefix, 0, $bytes)) {
            return false;
        }

        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $rest)) & 0xFF;

        return (ord($binary[$bytes]) & $mask) === (ord($prefix[$bytes]) & $mask);
    }
}
