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

namespace Daycry\Auth\Interfaces;

/**
 * Resolves a versioned secret reference configured by the deployment.
 */
interface ConfigurationSecretProviderInterface
{
    public function resolve(string $reference): ?string;
}
