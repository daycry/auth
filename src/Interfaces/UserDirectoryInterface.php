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

use Daycry\Auth\Entities\User;

/**
 * User lookups needed by the default SCIM directory.
 */
interface UserDirectoryInterface extends UserProviderInterface
{
    public function findByUuid(string $uuid): ?User;

    /**
     * @param list<int> $ids
     *
     * @return list<User>
     */
    public function findByIds(array $ids): array;
}
