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

namespace Daycry\Auth\Commands;

use CodeIgniter\CLI\CLI;
use CodeIgniter\I18n\Time;
use Daycry\Auth\Models\AuditLogModel;
use Daycry\Auth\Models\UserModel;
use InvalidArgumentException;
use Throwable;

/**
 * Reads recent entries from the audit log table.
 *
 * Usage:
 *   php spark auth:audit
 *   php spark auth:audit --since=24h
 *   php spark auth:audit --user=user@example.com
 *   php spark auth:audit --type=totp.enabled
 *   php spark auth:audit --limit=50
 *   php spark auth:audit verify [--from=<id>] [--anchor=<hash>]
 */
class AuditCommand extends BaseCommand
{
    protected $name        = 'auth:audit';
    protected $description = 'Show recent entries from the audit log.';
    protected $usage       = 'auth:audit [verify] [--since=24h] [--user=<email>] [--type=<event_type>] [--limit=<n>] [--from=<id>] [--anchor=<hash>]';

    /**
     * @var array<string, string>
     */
    protected $arguments = [
        'verify' => 'Walk the tamper-evident hash chain (AuthSecurity::$auditHashChain) and report the first broken link.',
    ];

    /**
     * @var array<string, string>
     */
    protected $options = [
        '--since'  => 'Time window, e.g. 24h, 7d, 30d (default: 7d).',
        '--user'   => 'Filter by user email.',
        '--type'   => 'Filter by event_type (e.g. totp.enabled).',
        '--limit'  => 'Maximum number of rows to display (default: 100, max: 500).',
        '--from'   => 'verify: start at this audit row id (its prev_hash becomes the anchor).',
        '--anchor' => 'verify: expected prev_hash of the oldest verified row (recorded after a purge).',
    ];

    public function run(array $params): int
    {
        if (($params[0] ?? null) === 'verify') {
            return $this->verify($params);
        }

        $since = (string) ($params['since'] ?? '7d');
        $email = (string) ($params['user'] ?? '');
        $type  = (string) ($params['type'] ?? '');
        $limit = max(1, min(500, (int) ($params['limit'] ?? 100)));

        try {
            $cutoff = $this->parseSince($since);
        } catch (Throwable $e) {
            $this->error('Invalid --since value: ' . $e->getMessage());

            return 1;
        }

        try {
            /** @var AuditLogModel $auditModel */
            $auditModel = model(AuditLogModel::class);

            $builder = $auditModel
                ->where('created_at >=', $cutoff->toDateTimeString())
                ->orderBy('id', 'DESC')
                ->limit($limit);

            if ($type !== '') {
                $builder = $builder->where('event_type', $type);
            }

            if ($email !== '') {
                /** @var UserModel $userModel */
                $userModel = model(UserModel::class);
                $user      = $userModel->findByCredentials(['email' => $email]);

                if ($user === null) {
                    $this->error('User not found: ' . $email);

                    return 1;
                }

                $builder = $builder->where('user_id', $user->id);
            }

            $rows = $builder->find();
        } catch (Throwable $e) {
            $this->error('Audit query failed: ' . $e->getMessage());

            return 1;
        }

        if ($rows === []) {
            $this->write('No audit entries match the filters.', 'yellow');

            return 0;
        }

        $head = ['ID', 'When', 'Event', 'User', 'IP', 'Metadata'];
        $body = [];

        foreach ($rows as $row) {
            $userId  = is_object($row) ? ($row->user_id ?? null) : ($row['user_id'] ?? null);
            $event   = is_object($row) ? ($row->event_type ?? '') : ($row['event_type'] ?? '');
            $created = is_object($row) ? ($row->created_at ?? '') : ($row['created_at'] ?? '');
            $ip      = is_object($row) ? ($row->ip_address ?? '') : ($row['ip_address'] ?? '');
            $rawMeta = is_object($row) ? ($row->metadata ?? null) : ($row['metadata'] ?? null);
            $rowId   = is_object($row) ? ($row->id ?? '') : ($row['id'] ?? '');

            $body[] = [
                (string) $rowId,
                (string) $created,
                (string) $event,
                $userId === null ? '' : (string) $userId,
                (string) $ip,
                is_string($rawMeta) ? $this->shortMeta($rawMeta) : '',
            ];
        }

        CLI::table($body, $head);

        return 0;
    }

    /**
     * `auth:audit verify`: exit code 0 when the chain is intact, 1 at the
     * first broken or missing link (or when it cannot be verified).
     *
     * @param array<int|string, string|null> $params
     */
    protected function verify(array $params): int
    {
        $from   = isset($params['from']) ? (int) $params['from'] : null;
        $anchor = isset($params['anchor']) ? strtolower(trim((string) $params['anchor'])) : null;

        if (($from !== null && $from < 1) || ($anchor !== null && preg_match('/^[0-9a-f]{64}$/', $anchor) !== 1)) {
            $this->error('Invalid --from or --anchor value.');

            return 1;
        }

        try {
            $report = service('auditHashChain')->verify($from, $anchor);
        } catch (Throwable $e) {
            $this->error('Audit chain verification failed: ' . $e->getMessage());

            return 1;
        }

        if (! $report->isIntact()) {
            $this->error('Audit chain BROKEN at row #' . $report->brokenId . ': ' . $report->reason . '.');
            if ($report->lastId !== null) {
                $this->write('Rows #' . $report->firstId . '..#' . $report->lastId . ' verified before the break.');
            }

            return 1;
        }

        if ($report->checked === 0) {
            $this->write('No chained audit rows to verify (' . $report->legacy . ' rows predate the chain).', 'yellow');

            return 0;
        }

        $this->write(sprintf(
            'Audit chain intact: %d rows verified (#%d..#%d), %d pre-chain rows skipped.',
            $report->checked,
            $report->firstId,
            $report->lastId,
            $report->legacy,
        ), 'green');
        $this->write('Anchor (prev_hash of row #' . $report->firstId . '): ' . ($report->anchor ?? 'genesis (none)'));

        return 0;
    }

    /**
     * Parses values like `24h`, `7d`, `30d`, `1w` into an absolute Time.
     */
    private function parseSince(string $expr): Time
    {
        $expr = strtolower(trim($expr));

        if ($expr === '' || ! preg_match('/^(\d+)([smhdw])$/', $expr, $m)) {
            throw new InvalidArgumentException("expected NNs|m|h|d|w, got '{$expr}'");
        }

        $n   = (int) $m[1];
        $now = Time::now();

        return match ($m[2]) {
            's'     => $now->subSeconds($n),
            'm'     => $now->subMinutes($n),
            'h'     => $now->subHours($n),
            'd'     => $now->subDays($n),
            default => $now->subDays($n * 7), // 'w'
        };
    }

    /**
     * Truncates a metadata JSON string to a single line for tabular display.
     */
    private function shortMeta(string $json): string
    {
        $compact = preg_replace('/\s+/', ' ', $json) ?? $json;

        return mb_strlen($compact) > 60
            ? mb_substr($compact, 0, 57) . '...'
            : $compact;
    }
}
