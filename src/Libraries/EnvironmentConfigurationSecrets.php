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

namespace Daycry\Auth\Libraries;

use Daycry\Auth\Interfaces\ConfigurationSecretProviderInterface;

final class EnvironmentConfigurationSecrets implements ConfigurationSecretProviderInterface
{
    public function resolve(string $reference): ?string
    {
        $value = getenv($reference);

        return is_string($value) && $value !== '' ? $value : null;
    }
}
