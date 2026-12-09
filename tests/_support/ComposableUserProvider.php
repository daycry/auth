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

use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\UserDirectoryInterface;
use Daycry\Auth\Interfaces\UserProvisioningInterface;
use Daycry\Auth\Models\UserModel;
use LogicException;

/**
 * Provider for testing composition with the standard auth tables.
 */
final class ComposableUserProvider implements UserProvisioningInterface, UserDirectoryInterface
{
    private UserModel $store;

    public function __construct()
    {
        $this->store = new class () extends UserModel {
            protected $returnType = ProvisionedUser::class;
        };
    }

    public function createUserEntity(array $data = []): User
    {
        return $this->store->createUserEntity($data);
    }

    public function createUser(User $user): User
    {
        if (! $user instanceof ProvisionedUser) {
            throw new LogicException('The flow did not use the provider entity factory.');
        }

        return $this->store->createUser($user);
    }

    public function findById($id): ?User
    {
        return $this->store->findById($id);
    }

    public function findByCredentials(array $credentials): ?User
    {
        return $this->store->findByCredentials($credentials);
    }

    public function findByUuid(string $uuid): ?User
    {
        return $this->store->findByUuid($uuid);
    }

    public function findByIds(array $ids): array
    {
        return $this->store->findByIds($ids);
    }

    public function updateActiveDate(User $user): void
    {
        $this->store->updateActiveDate($user);
    }

    public function save($data): bool
    {
        return $this->store->save($data);
    }

    public function update($id = null, $data = null): bool
    {
        return $this->store->update($id, $data);
    }
}
