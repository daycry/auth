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

namespace Daycry\Auth\Validation;

use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\SsoException;
use Daycry\Auth\Libraries\Jose\Jws;

/**
 * Validates and normalises the protocol settings of an SSO connection.
 *
 * OIDC keys: `issuer` (https, required), `client_id`, `client_secret`
 * (required), `token_auth_method` (`client_secret_basic`|`client_secret_post`),
 * `scopes`, `algorithms` (subset of RS/ES 256/384/512), explicit
 * `authorization_endpoint`, `token_endpoint`, `jwks_uri` (https; otherwise
 * read from the discovery document), claim names (`email_claim`,
 * `given_name_claim`, `family_name_claim`, `groups_claim`) and `role_mapping`.
 *
 * SAML keys: `idp_entity_id`, `idp_sso_url` (https), `idp_x509cert` (PEM or
 * base64; or `idp_x509cert_multi` list for rollover), optional
 * `sp_entity_id`, `sp_x509cert` + `sp_private_key` (signs AuthnRequests),
 * `name_id_format`, attribute names (`email_attribute`,
 * `given_name_attribute`, `family_name_attribute`, `groups_attribute`),
 * `role_mapping` and `allow_idp_initiated` (default false).
 *
 * `role_mapping` maps IdP group names to organization roles; `owner` can
 * never be granted through a mapping.
 */
final class SsoConnectionConfig
{
    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     *
     * @throws SsoException
     */
    public static function normalize(string $protocol, array $config): array
    {
        return match ($protocol) {
            SsoConnection::PROTOCOL_OIDC => self::oidc($config),
            SsoConnection::PROTOCOL_SAML => self::saml($config),
            default                      => throw SsoException::invalidConfig('protocol must be saml or oidc'),
        };
    }

    /**
     * Normalises a list of e-mail domains.
     *
     * @param list<mixed> $domains
     *
     * @return list<string>
     *
     * @throws SsoException
     */
    public static function domains(array $domains): array
    {
        $out = [];

        foreach ($domains as $domain) {
            $domain = strtolower(trim((string) $domain));
            if ($domain === '') {
                continue;
            }
            if (strlen($domain) > 253 || preg_match('/^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/', $domain) !== 1) {
                throw SsoException::invalidConfig('invalid domain ' . substr($domain, 0, 64));
            }
            $out[] = $domain;
        }

        $out = array_values(array_unique($out));
        if ($out === [] || count($out) > 50) {
            throw SsoException::invalidConfig('between 1 and 50 domains are required');
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function oidc(array $config): array
    {
        $out = [
            'issuer'            => self::httpsUrl($config['issuer'] ?? null, 'issuer'),
            'client_id'         => self::requiredString($config['client_id'] ?? null, 'client_id'),
            'client_secret'     => self::requiredString($config['client_secret'] ?? null, 'client_secret'),
            'token_auth_method' => $config['token_auth_method'] ?? 'client_secret_basic',
            'scopes'            => self::stringList($config['scopes'] ?? ['openid', 'email', 'profile'], 'scopes'),
            'algorithms'        => self::stringList($config['algorithms'] ?? ['RS256', 'ES256'], 'algorithms'),
            'email_claim'       => self::optionalString($config['email_claim'] ?? 'email', 'email_claim'),
            'given_name_claim'  => self::optionalString($config['given_name_claim'] ?? 'given_name', 'given_name_claim'),
            'family_name_claim' => self::optionalString($config['family_name_claim'] ?? 'family_name', 'family_name_claim'),
            'groups_claim'      => self::optionalString($config['groups_claim'] ?? 'groups', 'groups_claim'),
            'role_mapping'      => self::roleMapping($config['role_mapping'] ?? []),
        ];

        if (! in_array($out['token_auth_method'], ['client_secret_basic', 'client_secret_post'], true)) {
            throw SsoException::invalidConfig('token_auth_method');
        }
        if (! in_array('openid', $out['scopes'], true)) {
            throw SsoException::invalidConfig('scopes must include openid');
        }
        if ($out['algorithms'] === [] || array_diff($out['algorithms'], array_keys(Jws::ALGORITHMS)) !== []) {
            throw SsoException::invalidConfig('algorithms');
        }

        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $endpoint) {
            if (isset($config[$endpoint]) && $config[$endpoint] !== '') {
                $out[$endpoint] = self::httpsUrl($config[$endpoint], $endpoint);
            }
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function saml(array $config): array
    {
        $out = [
            'idp_entity_id'         => self::requiredString($config['idp_entity_id'] ?? null, 'idp_entity_id'),
            'idp_sso_url'           => self::httpsUrl($config['idp_sso_url'] ?? null, 'idp_sso_url'),
            'name_id_format'        => self::optionalString($config['name_id_format'] ?? 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', 'name_id_format'),
            'email_attribute'       => self::optionalString($config['email_attribute'] ?? 'email', 'email_attribute'),
            'given_name_attribute'  => self::optionalString($config['given_name_attribute'] ?? 'givenName', 'given_name_attribute'),
            'family_name_attribute' => self::optionalString($config['family_name_attribute'] ?? 'surname', 'family_name_attribute'),
            'groups_attribute'      => self::optionalString($config['groups_attribute'] ?? 'groups', 'groups_attribute'),
            'role_mapping'          => self::roleMapping($config['role_mapping'] ?? []),
            'allow_idp_initiated'   => (bool) ($config['allow_idp_initiated'] ?? false),
        ];

        $certs = [];
        if (isset($config['idp_x509cert']) && $config['idp_x509cert'] !== '') {
            $certs[] = self::certificate($config['idp_x509cert'], 'idp_x509cert');
        }

        foreach ((array) ($config['idp_x509cert_multi'] ?? []) as $cert) {
            $certs[] = self::certificate($cert, 'idp_x509cert_multi');
        }
        if ($certs === []) {
            throw SsoException::invalidConfig('idp_x509cert is required (signed assertions are mandatory)');
        }
        $out['idp_x509cert_multi'] = array_values(array_unique($certs));

        if (isset($config['sp_entity_id']) && $config['sp_entity_id'] !== '') {
            $out['sp_entity_id'] = self::requiredString($config['sp_entity_id'], 'sp_entity_id');
        }
        if (isset($config['sp_x509cert']) || isset($config['sp_private_key'])) {
            $out['sp_x509cert'] = self::certificate($config['sp_x509cert'] ?? null, 'sp_x509cert');
            $key                = self::requiredString($config['sp_private_key'] ?? null, 'sp_private_key');
            if (@openssl_pkey_get_private($key) === false) {
                throw SsoException::invalidConfig('sp_private_key is not a readable private key');
            }
            $out['sp_private_key'] = $key;
        }

        return $out;
    }

    private static function httpsUrl(mixed $value, string $name): string
    {
        if (! is_string($value) || strlen($value) > 2048 || filter_var($value, FILTER_VALIDATE_URL) === false
                                || strtolower((string) parse_url($value, PHP_URL_SCHEME)) !== 'https' || (string) parse_url($value, PHP_URL_HOST) === '') {
            throw SsoException::invalidConfig($name . ' must be an absolute https URL');
        }

        return $value;
    }

    private static function requiredString(mixed $value, string $name): string
    {
        if (! is_string($value) || trim($value) === '' || strlen($value) > 8192) {
            throw SsoException::invalidConfig($name . ' is required');
        }

        return trim($value);
    }

    private static function optionalString(mixed $value, string $name): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }

        return self::requiredString($value, $name);
    }

    /**
     * @return list<string>
     */
    private static function stringList(mixed $value, string $name): array
    {
        if (is_string($value)) {
            $value = preg_split('/[\s,]+/', $value, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        }
        if (! is_array($value)) {
            throw SsoException::invalidConfig($name);
        }

        $out = [];

        foreach ($value as $item) {
            $out[] = self::requiredString($item, $name);
        }

        return array_values(array_unique($out));
    }

    /**
     * @return array<string, string>
     */
    private static function roleMapping(mixed $value): array
    {
        if (! is_array($value)) {
            throw SsoException::invalidConfig('role_mapping must map IdP groups to roles');
        }

        $out = [];

        foreach ($value as $group => $role) {
            $role = strtolower(trim((string) $role));
            if ($role === 'owner' || $role === '' || ! is_string($group) || $group === '') {
                throw SsoException::invalidConfig('role_mapping entries need an IdP group and a role other than owner');
            }
            $out[$group] = $role;
        }

        return $out;
    }

    /**
     * Normalises a certificate to its base64 body and checks it parses.
     */
    private static function certificate(mixed $value, string $name): string
    {
        if (! is_string($value) || $value === '') {
            throw SsoException::invalidConfig($name . ' is required');
        }

        $body = preg_replace('/-----(BEGIN|END) CERTIFICATE-----|\s+/', '', $value) ?? '';
        $pem  = "-----BEGIN CERTIFICATE-----\n" . chunk_split($body, 64, "\n") . "-----END CERTIFICATE-----\n";
        // openssl_x509_read() warns on garbage: the base64 check and the
        // silenced call keep an operator typo a clean configuration error.
        if ($body === '' || base64_decode($body, true) === false || @openssl_x509_read($pem) === false) {
            throw SsoException::invalidConfig($name . ' is not a valid X.509 certificate');
        }

        return $body;
    }
}
