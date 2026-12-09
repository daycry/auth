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

namespace Daycry\Auth\Traits;

use CodeIgniter\Database\Exceptions\DatabaseException as DriverException;
use CodeIgniter\Entity\Entity;
use Daycry\Auth\Exceptions\DatabaseException;
use Throwable;

/**
 * Inserts a row and returns it as the model's entity WITHOUT reading it back.
 *
 * `insert()` followed by `find($id)` is unsafe in production:
 *  - behind a read/write splitter (MaxScale `readwritesplit`, ProxySQL, read
 *    replicas) the SELECT can reach a node that has not replicated the row
 *    yet, so `find()` returns null;
 *  - with `DBDebug = false` a failed INSERT makes `insert()` return false and
 *    `find(false)` returns null.
 * Either way a method typed to return the entity dies with a TypeError.
 *
 * This trait captures the exact row the model wrote (after timestamps and
 * every `beforeInsert` callback, e.g. UUID generation) through an
 * `afterInsert` callback and hydrates the entity from it, the same way a
 * query result is hydrated. A failed insert throws a DatabaseException that
 * names the error; it never includes the SQL, which may hold session ids or
 * other secrets.
 *
 * The using model must list `captureInsertedRow` in `$afterInsert`.
 */
trait HydratesInsertedRow
{
    /**
     * Row written by the last insert, as passed to `afterInsert`.
     *
     * @var array<string, mixed>|null
     */
    private ?array $capturedInsertRow = null;

    /**
     * `afterInsert` model callback: remembers the row that was written.
     *
     * @param array<string, mixed> $data
     *
     * @return array<string, mixed>
     */
    protected function captureInsertedRow(array $data): array
    {
        $row = $data['data'] ?? null;

        $this->capturedInsertRow = is_array($row) ? $row : null;

        return $data;
    }

    /**
     * Inserts $row and returns the stored record as the model's entity.
     *
     * @param array<string, mixed> $row
     *
     * @throws DatabaseException When the insert fails.
     */
    protected function insertAndHydrate(array $row): Entity
    {
        $this->capturedInsertRow = null;

        try {
            $id = $this->insert($row, true);
        } catch (Throwable $e) {
            if (! $e instanceof DriverException) {
                throw $e;
            }

            // Driver messages may include bound values or the original SQL.
            throw new DatabaseException(sprintf('Insert into "%s" failed (database error %s)', $this->table, $e->getCode()));
        }

        if ($id === false || $id === 0 || $id === '0' || $id === '') {
            throw new DatabaseException($this->describeInsertFailure());
        }

        // Fall back to the input row when callbacks were disabled for this call.
        $written                    = $this->capturedInsertRow ?? $row;
        $this->capturedInsertRow    = null;
        $written[$this->primaryKey] = $id;

        // Columns the INSERT left to their defaults are NULL in this schema;
        // expose them like find() would.
        foreach ($this->allowedFields as $field) {
            if (! array_key_exists($field, $written)) {
                $written[$field] = null;
            }
        }

        /** @var class-string<Entity> $class */
        $class  = $this->returnType;
        $entity = new $class();
        $entity->injectRawData($written);

        return $entity;
    }

    /**
     * Builds the failure message from validation or database errors.
     */
    private function describeInsertFailure(): string
    {
        $parts = [];

        foreach (array_keys($this->validation?->getErrors() ?? []) as $field) {
            $parts[] = $field . ': validation failed';
        }

        if ($parts === []) {
            $error = $this->db->error();

            if ((string) ($error['code'] ?? '0') !== '0') {
                $parts[] = 'database error ' . $error['code'];
            }
        }

        return sprintf(
            'Insert into "%s" failed%s',
            $this->table,
            $parts === [] ? ' (no error reported by the database)' : ': ' . implode('; ', $parts),
        );
    }
}
