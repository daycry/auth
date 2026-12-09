# Tamper-evident audit log

The [audit log](13-audit-and-compliance.md#audit-log) can be turned into a
hash chain: every row commits to the row written before it, so editing,
deleting, inserting or reordering rows after the fact is detected by
`php spark auth:audit verify`.

The feature is **opt-in** and disabled by default. With it disabled, the new
columns stay `NULL` and nothing else changes.

## Enabling

1. Run the migrations (`php spark migrate --all`). Migration
   `2026-11-18-120000` adds `prev_hash` / `entry_hash` (`CHAR(64)`, nullable)
   to `auth_audit_logs` and creates the single-row head table
   `auth_audit_chain` (configurable as `Config\Auth::$tables['audit_chain']`).
2. Make sure `Config\Encryption::$key` is set (the chain key is derived from it).
3. Enable the chain:

```php
// app/Config/AuthSecurity.php (or setting('AuthSecurity.auditHashChain', true))
public bool $auditHashChain = true;
```

Rows written before the chain was enabled keep `NULL` hashes and are reported
as *pre-chain* rows by the verifier; they are not covered by the chain.

## How the chain is computed

```
entry_hash = HMAC-SHA256(key, prev_hash || canonical_json(row))
```

- `prev_hash` is the `entry_hash` of the previously appended row (empty for the
  very first chained row, the *genesis* row).
- `canonical_json(row)` is the JSON object of the immutable columns in this
  fixed order: `user_id`, `actor_id` (integers or `null`), `event_type`,
  `ip_address`, `user_agent`, `metadata` (strings or `null`) and `created_at`
  (`Y-m-d H:i:s`). It is encoded with unescaped slashes and Unicode.
- `key = HKDF-SHA256(Encryption::$key, 32 bytes, info = "daycry/auth audit-log hash chain v1")`.
  Because the key is secret, someone with write access to the database alone
  cannot recompute a valid chain after altering a row.

`AuditLogger` truncates `user_agent` to 500 and `event_type` to 64 characters
(the column sizes) before hashing so a database that silently truncates long
values cannot break verification.

## Serialized appends and ordering

Appending runs in a transaction (or joins the caller's transaction):

1. `UPDATE auth_audit_chain SET updated_at = … WHERE id = 1` takes the chain
   lock: an exclusive row lock on MySQL/MariaDB (InnoDB), PostgreSQL and SQL
   Server, and the single-writer database lock on SQLite. Concurrent appends
   wait here until the holder commits.
2. The head is re-read with a locking read (`FOR UPDATE` on MySQL, PostgreSQL
   and Oracle, `WITH (UPDLOCK, HOLDLOCK)` on SQL Server, a plain read on SQLite,
   which already holds the write lock) so a REPEATABLE READ snapshot taken
   earlier in an enclosing transaction cannot return a stale head.
3. The audit row is inserted with `prev_hash = head.last_hash`, then the head
   moves to the new row (`last_id`, `last_hash`).

Because the lock is held from before the insert until commit, auto-increment
ids are assigned in chain order. The verifier walks rows by ascending `id`; the
links themselves prove the order (each row names its predecessor's hash), so a
swap of two rows breaks the links.

Driver notes:

- **PostgreSQL** at `REPEATABLE READ`/`SERIALIZABLE`: a concurrent append may
  fail with a serialization error. The failure is logged at `warning` level
  and, like every audit failure, never breaks the user-facing flow. The default
  `READ COMMITTED` simply waits.
- **SQLite**: writers are serialized by the database. In WAL mode a writer whose
  snapshot is stale gets `SQLITE_BUSY`; the event is logged and dropped.
- If the encryption key is missing, the row is still stored **unchained** (and
  an `error` is logged), so the event is not lost; the verifier then reports
  that row.
- If an audit append fails inside a caller's transaction (for example refresh
  token rotation), the caller's transaction is rolled back as before.

## Verifying

```bash
php spark auth:audit verify
php spark auth:audit verify --from=1200
php spark auth:audit verify --anchor=3f1c…e9
```

| Outcome | Exit code |
|---|---|
| Intact chain (prints the number of rows, the id range and the anchor) | `0` |
| No chained rows yet | `0` |
| First broken link: row id and reason | `1` |
| Invalid options or missing encryption key | `1` |

Reported failures:

| Reason | Typical cause |
|---|---|
| `entry_hash does not match the row content` | A column of that row was edited. |
| `prev_hash does not match the previous row` | A row before it was deleted, a row was inserted, or rows were reordered. |
| `the row carries no hash` | A row was inserted directly (outside `AuditLogger`), or the chain was disabled for a while. |
| `the chain head points to row #N which is missing or altered` | The most recent rows were deleted. |
| `does not continue the expected anchor` | `--anchor` was given and the oldest rows were removed or altered. |

`--from=<id>` starts at that row; its `prev_hash` is taken as the anchor (the
link to earlier rows is not checked).

## Retention and anchors

`php spark auth:purge` with `AuthSecurity::$auditRetentionDays > 0` keeps the
chain verifiable when the chain is enabled:

- it deletes only a **contiguous prefix** of rows (ids below the oldest row
  that is newer than the cutoff), so no gap appears inside the chain;
- it always keeps the newest row (the head keeps pointing to an existing row);
- it prints the new **anchor** — the `prev_hash` of the oldest remaining row.

The verifier accepts a non-genesis first row and prints that anchor. Store the
anchor printed by each purge (or by `verify`) outside the database — a ticket,
a log shipper, a WORM bucket — and pass it back with `--anchor` to prove that
nobody removed more history than the retention policy did.

## Limits and key rotation

- A hash chain proves integrity **relative to the key and the anchors you keep**.
  An attacker who deletes the oldest rows *and* nothing else produces a chain
  that still verifies from a new anchor; compare with the anchors you stored.
  Deleting the newest rows is detected through the head row, unless the
  attacker also rewrites the head; ship the head hash (`auth_audit_chain.last_hash`)
  externally if you need protection against a full database compromise.
- **Key rotation:** the chain key is derived from `Encryption::$key`. After
  rotating it, list the old key in `Encryption::$previousKeys`: new rows are
  written with the new key, and the verifier accepts a row hashed with any
  configured key. Removing the old key from `previousKeys` makes every older
  row fail with `entry_hash does not match` — purge those rows first (and keep
  the printed anchor), or keep the old key listed for as long as you retain them.
- Changing the HKDF info string (`AuditHashChain::KEY_INFO`) invalidates every
  existing chain; it is versioned for that reason.

## Extending

`service('auditHashChain')` returns `Daycry\Auth\Services\AuditHashChain`.
Override it in `app/Config/Services.php` to change the canonical form, the key
derivation (`deriveKey()`), or the head table. The audit logger uses it through
the protected `AuditLogger::hashChain()` hook.
