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

namespace Daycry\Auth\Services\Configuration;

use Daycry\Auth\Config\Auth;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Config\AuthIdentityProvider;
use Daycry\Auth\Config\AuthLdap;
use Daycry\Auth\Config\AuthOAuth;
use Daycry\Auth\Config\AuthOrganizations;
use Daycry\Auth\Config\AuthSecurity;
use Daycry\Auth\Config\AuthWebhooks;
use Daycry\Auth\Exceptions\ConfigurationException;
use ReflectionClass;
use ReflectionProperty;

/**
 * The public inventory is discovered from the package schema. Read and write
 * capability is granted separately to reviewed, scalar runtime options.
 */
final class ConfigurationCatalog
{
    private const CONFIGS = [
        Auth::class,
        AuthSecurity::class,
        AuthOAuth::class,
        AuthLdap::class,
        AuthOrganizations::class,
        AuthIdentityProvider::class,
        AuthWebhooks::class,
    ];

    /**
     * @var array<string, array{type: 'boolean'|'integer', critical: bool, min?: int, max?: int}>
     */
    private const EDITORS = [
        'Auth.allowRegistration'                         => ['type' => 'boolean', 'critical' => true],
        'Auth.maxConcurrentSessions'                     => ['type' => 'integer', 'critical' => true, 'min' => 0, 'max' => 1000],
        'AuthSecurity.recordActiveDate'                  => ['type' => 'boolean', 'critical' => false],
        'AuthSecurity.dataExportMaxRecords'              => ['type' => 'integer', 'critical' => false, 'min' => 1, 'max' => 5000],
        'AuthSecurity.suspiciousLoginAlerts'             => ['type' => 'boolean', 'critical' => true],
        'AuthSecurity.securityNotificationEmails'        => ['type' => 'boolean', 'critical' => true],
        'AuthSecurity.loginRetentionDays'                => ['type' => 'integer', 'critical' => true, 'min' => 0, 'max' => 3650],
        'AuthSecurity.auditRetentionDays'                => ['type' => 'integer', 'critical' => true, 'min' => 0, 'max' => 3650],
        'AuthSecurity.tokenLastUsedThrottle'             => ['type' => 'integer', 'critical' => false, 'min' => 0, 'max' => 86400],
        'AuthSecurity.activeDateThrottle'                => ['type' => 'integer', 'critical' => false, 'min' => 0, 'max' => 86400],
        'AuthSecurity.minimumPasswordLengthSingleFactor' => ['type' => 'integer', 'critical' => true, 'min' => 15, 'max' => 128],
        'AuthSecurity.passwordHistorySize'               => ['type' => 'integer', 'critical' => true, 'min' => 0, 'max' => 50],
        'AuthSecurity.passwordMaxAge'                    => ['type' => 'integer', 'critical' => true, 'min' => 0, 'max' => 3650],
        'AuthSecurity.passwordResetLifetime'             => ['type' => 'integer', 'critical' => true, 'min' => 60, 'max' => 86400],
        'AuthSecurity.emailChangeLifetime'               => ['type' => 'integer', 'critical' => true, 'min' => 60, 'max' => 86400],
        'AuthOrganizations.invitationLifetime'           => ['type' => 'integer', 'critical' => true, 'min' => 60, 'max' => 2592000],
        'AuthOrganizations.maxOrganizationsPerUser'      => ['type' => 'integer', 'critical' => false, 'min' => 0, 'max' => 1000],
        'AuthOrganizations.maxPendingInvitations'        => ['type' => 'integer', 'critical' => false, 'min' => 0, 'max' => 1000],
        'AuthOrganizations.scimMaxResults'               => ['type' => 'integer', 'critical' => false, 'min' => 1, 'max' => 1000],
        'AuthOrganizations.scimRateLimit'                => ['type' => 'integer', 'critical' => true, 'min' => 1, 'max' => 10000],
        'AuthIdentityProvider.endpointRequestsPerMinute' => ['type' => 'integer', 'critical' => true, 'min' => 1, 'max' => 10000],
        'AuthIdentityProvider.authorizationCodeLifetime' => ['type' => 'integer', 'critical' => true, 'min' => 30, 'max' => 600],
        'AuthIdentityProvider.accessTokenLifetime'       => ['type' => 'integer', 'critical' => true, 'min' => 60, 'max' => 86400],
        'AuthIdentityProvider.idTokenLifetime'           => ['type' => 'integer', 'critical' => true, 'min' => 60, 'max' => 86400],
    ];

    private const SENSITIVE = [
        'AuthOAuth.providers',
        'AuthLdap.bindPassword',
        'AuthSecurity.captcha',
        'AuthIdentityProvider.signingKeys',
        'AuthWebhooks.endpoints',
        'Email.SMTPPass',
        'Encryption.key',
        'JWT.signer',
    ];

    public function __construct(private readonly AuthAdmin $policy)
    {
    }

    /**
     * @return array<string, array{type: string, mode: string, critical: bool, min?: int, max?: int, choices?: list<string>}>
     */
    public function definitions(): array
    {
        $definitions = [];

        foreach (self::CONFIGS as $class) {
            $reflection = new ReflectionClass($class);

            foreach ($reflection->getProperties(ReflectionProperty::IS_PUBLIC) as $property) {
                if ($property->isStatic() || $property->getDeclaringClass()->getName() !== $class) {
                    continue;
                }
                $key               = $reflection->getShortName() . '.' . $property->getName();
                $definitions[$key] = [
                    'type'     => (string) $property->getType(),
                    'mode'     => in_array($key, self::SENSITIVE, true) ? 'secret' : 'deployment',
                    'critical' => false,
                ];
                if (isset(self::EDITORS[$key])) {
                    $definitions[$key] = self::EDITORS[$key] + ['mode' => $this->editable($key) ? 'runtime' : 'locked'];
                }
                if ($key === ConfigurationSecrets::LDAP_BIND_PASSWORD && $this->editable($key)) {
                    $definitions[$key] = [
                        'type'     => 'reference',
                        'mode'     => 'reference',
                        'critical' => true,
                        'choices'  => (new ConfigurationSecrets($this->policy))->aliases($key),
                    ];
                }
            }
        }

        foreach (['Email.SMTPPass', 'Encryption.key', 'JWT.signer'] as $key) {
            $definitions[$key] = ['type' => 'secret', 'mode' => 'secret', 'critical' => true];
        }

        ksort($definitions);

        return $definitions;
    }

    public function readable(string $key): bool
    {
        return isset(self::EDITORS[$key]);
    }

    public function editable(string $key): bool
    {
        return ($this->readable($key) || (new ConfigurationSecrets($this->policy))->aliases($key) !== [])
            && ! in_array($key, $this->policy->lockedSettings, true);
    }

    public function critical(string $key): bool
    {
        return $key === ConfigurationSecrets::LDAP_BIND_PASSWORD || (self::EDITORS[$key]['critical'] ?? false);
    }

    public function keyFor(string $class, string $property): ?string
    {
        foreach (self::CONFIGS as $config) {
            if (is_a($class, $config, true)) {
                $key = substr($config, strrpos($config, '\\') + 1) . '.' . $property;

                return $this->readable($key) || $key === ConfigurationSecrets::LDAP_BIND_PASSWORD ? $key : null;
            }
        }

        return null;
    }

    public function normalize(string $key, mixed $value): bool|int|string
    {
        if (! $this->editable($key)) {
            throw new ConfigurationException('This setting cannot be edited: ' . $key, 422);
        }
        if ($key === ConfigurationSecrets::LDAP_BIND_PASSWORD) {
            if (! is_string($value)) {
                throw new ConfigurationException('Invalid secret reference.', 422);
            }
            (new ConfigurationSecrets($this->policy))->resolve($key, $value);

            return $value;
        }

        $editor = self::EDITORS[$key];

        if ($editor['type'] === 'boolean') {
            return match ($value) {
                true, '1'  => true,
                false, '0' => false,
                default    => throw new ConfigurationException('Invalid boolean for ' . $key, 422),
            };
        }

        if (is_string($value)) {
            $value = filter_var($value, FILTER_VALIDATE_INT);
        }
        if (! is_int($value) || $value < $editor['min'] || $value > $editor['max']) {
            throw new ConfigurationException('Value out of range for ' . $key, 422);
        }

        return $value;
    }
}
