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
use Daycry\Auth\Exceptions\ValidationException;

/**
 * Optional capability of the configured user provider for account creation.
 */
interface UserProvisioningInterface extends UserProviderInterface
{
    /**
     * Builds an unsaved instance of the provider's user entity.
     *
     * @param array<string, mixed> $data
     */
    public function createUserEntity(array $data = []): User;

    /**
     * Creates a new account, its password identity when supplied, and its
     * default group assignment. Returns the persisted entity with its ID
     * and UUID. Writes use the caller's Auth.DBGroup transaction.
     *
     * @throws ValidationException
     */
    public function createUser(User $user): User;
}
