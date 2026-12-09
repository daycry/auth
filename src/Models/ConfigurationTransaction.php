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

namespace Daycry\Auth\Models;

use Closure;
use CodeIgniter\Database\BaseConnection;
use Daycry\Auth\Exceptions\ConfigurationException;
use Throwable;

final class ConfigurationTransaction
{
    /**
     * @template T
     *
     * @param Closure(): T $write
     *
     * @return T
     */
    public static function run(BaseConnection $db, Closure $write): mixed
    {
        if ($db->transDepth !== 0 || ! $db->transBegin()) {
            throw new ConfigurationException('The configuration transaction could not start.', 503);
        }

        try {
            $result = $write();
            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new ConfigurationException('The configuration transaction could not commit.', 503);
            }

            return $result;
        } catch (Throwable $e) {
            self::rollback($db);

            throw $e;
        }
    }

    private static function rollback(BaseConnection $db): void
    {
        if ($db->transDepth > 0) {
            $db->transRollback();
        }
        // @phpstan-ignore function.alreadyNarrowedType (Older supported CodeIgniter versions lack this API.)
        if ($db->transDepth === 0 && ! $db->transStatus() && method_exists($db, 'resetTransStatus')) {
            $db->resetTransStatus();
        }
    }
}
