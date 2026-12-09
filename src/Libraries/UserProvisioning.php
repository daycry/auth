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

use CodeIgniter\Exceptions\LogicException;
use Config\Database;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Interfaces\UserProviderInterface;
use Daycry\Auth\Interfaces\UserProvisioningInterface;
use Throwable;

final class UserProvisioning
{
    public static function requireProvider(UserProviderInterface $provider): UserProvisioningInterface
    {
        if (! $provider instanceof UserProvisioningInterface) {
            throw new LogicException('Account creation requires Auth::$userProvider to implement ' . UserProvisioningInterface::class . '; got ' . $provider::class . '.');
        }

        return $provider;
    }

    /**
     * Writes an account and its flow-specific records on the shared connection.
     * An enclosing transaction, if present, must also roll back on failure.
     *
     * @param callable(): User $write
     */
    public static function transaction(callable $write): User
    {
        $db    = Database::connect(setting('Auth.DBGroup'));
        $depth = $db->transDepth;
        if (! $db->transBegin()) {
            throw new DatabaseException('Could not start the database transaction.');
        }

        try {
            $user = $write();
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('Could not commit the database transaction.');
            }

            return $user;
        } catch (Throwable $e) {
            if ($db->transDepth > $depth && ! $db->transRollback()) {
                throw new DatabaseException('Could not roll back the database transaction.', 0, $e);
            }
            // @phpstan-ignore function.alreadyNarrowedType (Older supported CodeIgniter versions have no status reset API.)
            if ($depth === 0 && ! $db->transStatus() && method_exists($db, 'resetTransStatus')) {
                $db->resetTransStatus();
            }

            throw $e;
        }
    }
}
