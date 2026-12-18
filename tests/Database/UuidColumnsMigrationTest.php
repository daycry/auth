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

namespace Tests\Database;

use Daycry\Auth\Database\Migrations\AddUuidColumns;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Models\UserModel;
use Tests\Support\DatabaseTestCase;

/**
 * @internal
 */
final class UuidColumnsMigrationTest extends DatabaseTestCase
{
    public function testRetryAfterAnInterruptedRunCompletesInsteadOfFailingOnTheColumn(): void
    {
        $table = config('Auth')->tables['users'];

        /** @var User $user */
        $user = fake(UserModel::class);

        // State left by a run that added the column but died during the
        // backfill: column present, row without uuid, unique index missing.
        $this->dropUuidIndex($table);
        $this->db->table($table)->where('id', $user->id)->update(['uuid' => null]);

        (new AddUuidColumns())->up();

        $uuid = $this->db->table($table)->select('uuid')->where('id', $user->id)->get()->getRow()->uuid;
        $this->assertMatchesRegularExpression('/\A[0-9a-f-]{36}\z/', (string) $uuid);
        $this->assertSame(1, $this->countUuidIndexes($table));
    }

    public function testRunningAgainOnACompleteSchemaChangesNothing(): void
    {
        $table = config('Auth')->tables['users'];

        /** @var User $user */
        $user   = fake(UserModel::class);
        $before = $this->db->table($table)->select('uuid')->where('id', $user->id)->get()->getRow()->uuid;

        (new AddUuidColumns())->up();

        $after = $this->db->table($table)->select('uuid')->where('id', $user->id)->get()->getRow()->uuid;
        $this->assertSame($before, $after);
        $this->assertSame(1, $this->countUuidIndexes($table));
    }

    private function dropUuidIndex(string $table): void
    {
        foreach ($this->db->getIndexData($table) as $name => $index) {
            if ((array) $index->fields === ['uuid']) {
                $this->db->query('DROP INDEX ' . $this->db->escapeIdentifiers((string) $name));
            }
        }

        $this->assertSame(0, $this->countUuidIndexes($table));
    }

    private function countUuidIndexes(string $table): int
    {
        $count = 0;

        foreach ($this->db->getIndexData($table) as $index) {
            if ((array) $index->fields === ['uuid']) {
                $count++;
            }
        }

        return $count;
    }
}
