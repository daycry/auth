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

namespace Daycry\Auth\Services;

use CodeIgniter\Database\BaseConnection;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Models\AuditLogModel;
use RuntimeException;
use Throwable;

/**
 * Tamper-evident hash chain over the audit log (`AuthSecurity::$auditHashChain`).
 *
 * Every chained row stores `prev_hash` (the `entry_hash` of the row appended
 * before it, NULL for the genesis row) and
 * `entry_hash = HMAC-SHA256(key, prev_hash || canonical JSON)` where the JSON
 * covers the row's immutable columns. The key is derived with HKDF-SHA256 from
 * the application encryption key and {@see self::KEY_INFO}, so an attacker with
 * database access alone cannot recompute a valid chain after editing a row.
 *
 * Appends are serialized through the single-row head table: the append
 * transaction first writes the head row (an exclusive row lock on MySQL,
 * PostgreSQL and SQL Server; the database write lock on SQLite), re-reads it
 * with a locking read, inserts the audit row and moves the head. Ids are
 * therefore assigned in chain order, and verification walks rows by
 * ascending id. The head also records the newest link, so deleting the most
 * recent rows is detected as well.
 */
class AuditHashChain
{
    /**
     * HKDF info string. Changing it invalidates every existing chain.
     */
    public const KEY_INFO = 'daycry/auth audit-log hash chain v1';

    /**
     * Primary key of the single head row.
     */
    public const HEAD_ID = 1;

    /**
     * Immutable columns covered by the hash, in canonical order.
     */
    public const COLUMNS = ['user_id', 'actor_id', 'event_type', 'ip_address', 'user_agent', 'metadata', 'created_at'];

    /**
     * Rows read per verification batch.
     */
    protected int $batchSize = 500;

    /**
     * Whether new audit rows are chained.
     */
    public function isEnabled(): bool
    {
        return (bool) (setting('AuthSecurity.auditHashChain') ?? false);
    }

    /**
     * Chain keys: the current one first, then those derived from
     * `Encryption::$previousKeys` (verification only).
     *
     * @return list<string>
     *
     * @throws RuntimeException When no encryption key is configured.
     */
    public function keys(): array
    {
        $config  = config('Encryption');
        $secrets = [(string) $config->key];

        foreach ((array) $config->previousKeys as $previous) {
            if (is_string($previous) && $previous !== '') {
                $secrets[] = $previous;
            }
        }

        if ($secrets[0] === '') {
            throw new RuntimeException('The audit hash chain needs Encryption::$key to be set.');
        }

        return array_values(array_unique(array_map($this->deriveKey(...), $secrets)));
    }

    /**
     * HKDF-SHA256 with the fixed info string.
     */
    protected function deriveKey(string $secret): string
    {
        return hash_hkdf('sha256', $secret, 32, self::KEY_INFO);
    }

    /**
     * Canonical JSON of the immutable columns, stable across drivers (integers
     * as integers, everything else as strings, timestamps as Y-m-d H:i:s).
     *
     * @param array<string, mixed> $row
     */
    public function canonical(array $row): string
    {
        $data = [];

        foreach (self::COLUMNS as $column) {
            $value = $row[$column] ?? null;

            if ($value === null || ($value === '' && in_array($column, ['user_id', 'actor_id'], true))) {
                $data[$column] = null;
            } elseif (in_array($column, ['user_id', 'actor_id'], true)) {
                $data[$column] = (int) $value;
            } elseif ($column === 'created_at') {
                $data[$column] = $this->normalizeDate($value);
            } else {
                $data[$column] = (string) $value;
            }
        }

        return json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * HMAC-SHA256(key, prev_hash || canonical JSON), lowercase hex.
     *
     * @param array<string, mixed> $row
     */
    public function computeHash(?string $prevHash, array $row, string $key): string
    {
        return hash_hmac('sha256', ($prevHash ?? '') . $this->canonical($row), $key);
    }

    /**
     * Inserts a chained audit row. Runs in its own transaction (or joins the
     * caller's) so the head and the row move together.
     *
     * @param array<string, mixed> $row Values for the immutable columns.
     *
     * @return int The new row id.
     *
     * @throws Throwable On any database failure (the caller decides how to log it).
     */
    public function append(AuditLogModel $model, array $row): int
    {
        $key = $this->keys()[0];
        $db  = $model->builder()->db();

        $row['user_agent'] = isset($row['user_agent']) ? mb_substr((string) $row['user_agent'], 0, 500) : null;
        $row['event_type'] = mb_substr((string) $row['event_type'], 0, 64);

        $db->transBegin();

        try {
            $prev              = $this->lockHead($db)['last_hash'];
            $row['prev_hash']  = $prev;
            $row['entry_hash'] = $this->computeHash($prev, $row, $key);

            if ($model->insert($row) === false) {
                throw new DatabaseException('The audit row could not be inserted.');
            }
            $id = (int) $model->getInsertID();

            $db->table($this->headTable())->where('id', self::HEAD_ID)->update([
                'last_id'    => $id,
                'last_hash'  => $row['entry_hash'],
                'updated_at' => Time::now()->format('Y-m-d H:i:s'),
            ]);

            if (! $db->transStatus() || ! $db->transCommit()) {
                throw new DatabaseException('The audit hash chain could not commit.');
            }

            return $id;
        } catch (Throwable $e) {
            $db->transRollback();

            throw $e;
        }
    }

    /**
     * Takes the chain lock and returns the head (created on first use).
     *
     * @return array{last_id: int|null, last_hash: string|null}
     */
    protected function lockHead(BaseConnection $db): array
    {
        $table = $this->headTable();
        $now   = Time::now()->format('Y-m-d H:i:s');

        // A write first: exclusive row lock (MySQL/PostgreSQL/SQL Server) or
        // the single-writer lock (SQLite), held until commit.
        $db->table($table)->where('id', self::HEAD_ID)->update(['updated_at' => $now]);

        $head = $this->readHead($db, true);
        if ($head === null) {
            $db->table($table)->insert(['id' => self::HEAD_ID, 'last_id' => null, 'last_hash' => null, 'updated_at' => $now]);
            $head = ['last_id' => null, 'last_hash' => null];
        }

        return $head;
    }

    /**
     * Reads the head row. With $forUpdate a locking (current) read is used
     * where the driver supports it, so a REPEATABLE READ snapshot taken earlier
     * in an enclosing transaction cannot return a stale head.
     *
     * @return array{last_id: int|null, last_hash: string|null}|null
     */
    public function readHead(?BaseConnection $db = null, bool $forUpdate = false): ?array
    {
        $db ??= $this->model()->builder()->db();
        $table = $db->protectIdentifiers($this->headTable(), true);
        $sql   = 'SELECT last_id, last_hash FROM ' . $table;

        if ($forUpdate && $db->DBDriver === 'SQLSRV') {
            $sql .= ' WITH (UPDLOCK, HOLDLOCK)';
        }
        $sql .= ' WHERE id = ' . self::HEAD_ID;
        if ($forUpdate && in_array($db->DBDriver, ['MySQLi', 'Postgre', 'OCI8'], true)) {
            $sql .= ' FOR UPDATE';
        }

        $row = $db->query($sql)->getRowArray();
        if (! is_array($row)) {
            return null;
        }

        return [
            'last_id'   => $row['last_id'] === null ? null : (int) $row['last_id'],
            'last_hash' => $row['last_hash'] === null || $row['last_hash'] === '' ? null : (string) $row['last_hash'],
        ];
    }

    /**
     * Walks the chain by ascending id and stops at the first broken or missing link.
     *
     * @param int|null    $fromId Start at this id; its `prev_hash` becomes the anchor.
     * @param string|null $anchor Expected `prev_hash` of the first verified row.
     */
    public function verify(?int $fromId = null, ?string $anchor = null): AuditChainVerification
    {
        $keys   = $this->keys();
        $model  = $this->model();
        $db     = $model->builder()->db();
        $table  = $model->getTable();
        $report = new AuditChainVerification();
        $lastId = $fromId === null ? 0 : $fromId - 1;
        $prev   = null;
        $rounds = 0;

        do {
            while (true) {
                $rows = $db->table($table)
                    ->select('id, ' . implode(', ', self::COLUMNS) . ', prev_hash, entry_hash')
                    ->where('id >', $lastId)->orderBy('id', 'ASC')->limit($this->batchSize)
                    ->get()->getResultArray();
                if ($rows === []) {
                    break;
                }

                foreach ($rows as $row) {
                    $id     = (int) $row['id'];
                    $lastId = $id;
                    $entry  = $this->hashOrNull($row['entry_hash'] ?? null);
                    $link   = $this->hashOrNull($row['prev_hash'] ?? null);

                    if ($report->firstId === null) {
                        if ($entry === null && $link === null) {
                            $report->legacy++;

                            continue;
                        }
                        $report->firstId = $id;
                        $report->anchor  = $link;
                        if ($anchor !== null && ($link === null || ! hash_equals(strtolower($anchor), $link))) {
                            return $report->fail($id, 'the oldest remaining row does not continue the expected anchor (earlier rows were removed or altered)');
                        }
                    } elseif ($entry === null) {
                        return $report->fail($id, 'the row carries no hash (written outside the chain or while it was disabled)');
                    } elseif ($link === null || $prev === null || ! hash_equals($prev, $link)) {
                        return $report->fail($id, 'prev_hash does not match the previous row (a row was deleted, inserted or reordered)');
                    }

                    if ($entry === null || ! $this->matchesAnyKey($link, $row, $entry, $keys)) {
                        return $report->fail($id, 'entry_hash does not match the row content (the row was edited)');
                    }

                    $prev           = $entry;
                    $report->lastId = $id;
                    $report->checked++;
                }
            }

            $head = $this->readHead($db);
        } while ($head !== null && $head['last_id'] !== null && $head['last_id'] > $lastId && ++$rounds < 3);

        if ($head !== null && $head['last_hash'] !== null) {
            if ($report->lastId === null || $prev === null || $head['last_id'] !== $report->lastId || ! hash_equals($head['last_hash'], $prev)) {
                return $report->fail(
                    $head['last_id'] ?? 0,
                    'the chain head points to row #' . $head['last_id'] . ' which is missing or altered (recent rows were deleted)',
                );
            }
        }

        return $report;
    }

    /**
     * Retention for a chained log: deletes only a contiguous id prefix of rows
     * older than $cutoff and always keeps the newest row, so the oldest
     * remaining row's `prev_hash` becomes the verification anchor.
     *
     * @return array{deleted: int, anchor: string|null, anchorId: int|null}
     */
    public function purgeBefore(string $cutoff, int $batchSize): array
    {
        $model = $this->model();
        $db    = $model->builder()->db();
        $table = $model->getTable();

        $newest = $db->table($table)->selectMax('id', 'max_id')->get()->getRowArray();
        $newest = (int) ($newest['max_id'] ?? 0);
        $kept   = $db->table($table)->selectMin('id', 'min_id')->where('created_at >=', $cutoff)->get()->getRowArray();
        $bound  = isset($kept['min_id']) ? min((int) $kept['min_id'], $newest) : $newest;

        $deleted = 0;

        while ($bound > 0) {
            $ids = array_column(
                $db->table($table)->select('id')->where('id <', $bound)->orderBy('id', 'ASC')->limit($batchSize)->get()->getResultArray(),
                'id',
            );
            if ($ids === []) {
                break;
            }
            if ($db->table($table)->whereIn('id', $ids)->delete() === false) {
                throw new DatabaseException('Audit retention could not delete a batch.');
            }
            $deleted += count($ids);
        }

        $oldest = $db->table($table)->select('id, prev_hash')->where('entry_hash IS NOT NULL')
            ->orderBy('id', 'ASC')->limit(1)->get()->getRowArray();

        return [
            'deleted'  => $deleted,
            'anchor'   => is_array($oldest) ? $this->hashOrNull($oldest['prev_hash'] ?? null) : null,
            'anchorId' => is_array($oldest) ? (int) $oldest['id'] : null,
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @param list<string>         $keys
     */
    protected function matchesAnyKey(?string $prev, array $row, string $entry, array $keys): bool
    {
        foreach ($keys as $key) {
            if (hash_equals($this->computeHash($prev, $row, $key), $entry)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Name of the head table.
     */
    protected function headTable(): string
    {
        return setting('Auth.tables')['audit_chain'] ?? 'auth_audit_chain';
    }

    /**
     * The audit log model.
     */
    protected function model(): AuditLogModel
    {
        /** @var AuditLogModel */
        return model(AuditLogModel::class);
    }

    private function hashOrNull(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? strtolower(trim($value)) : null;
    }

    private function normalizeDate(mixed $value): string
    {
        $value = (string) $value;

        if (preg_match('/^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})/', $value, $m) === 1) {
            return $m[1] . ' ' . $m[2];
        }

        return $value;
    }
}
