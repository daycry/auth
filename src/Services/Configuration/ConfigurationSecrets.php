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

use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Exceptions\ConfigurationException;
use Throwable;

final class ConfigurationSecrets
{
    public const LDAP_BIND_PASSWORD = 'AuthLdap.bindPassword';

    public function __construct(private readonly AuthAdmin $policy)
    {
    }

    /**
     * @return list<string>
     */
    public function aliases(string $key): array
    {
        if ($key !== self::LDAP_BIND_PASSWORD) {
            return [];
        }

        return array_values(array_filter(
            array_keys($this->policy->secretReferences[$key] ?? []),
            static fn (string $alias): bool => preg_match('/\A[a-zA-Z][a-zA-Z0-9._-]{0,63}\z/', $alias) === 1,
        ));
    }

    public function resolve(string $key, string $alias): string
    {
        if (! in_array($alias, $this->aliases($key), true)) {
            throw new ConfigurationException('The selected secret reference is not available.', 422);
        }

        $type = $this->policy->secretProvider;

        try {
            $secret = (new $type())->resolve($this->policy->secretReferences[$key][$alias]);
        } catch (Throwable) {
            throw new ConfigurationException('The secret provider is unavailable.', 503);
        }
        if ($secret === null || $secret === '') {
            throw new ConfigurationException('The selected secret reference is not provisioned.', 503);
        }

        return $secret;
    }
}
