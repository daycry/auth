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

use Throwable;

/**
 * Outbound webhook maintenance (docs/28-webhooks.md).
 *
 * Usage:
 *   php spark auth:webhooks retry [--limit 100]
 *   php spark auth:webhooks list [--status pending|failed|delivered] [--limit 50]
 *   php spark auth:webhooks purge [--days 30]
 */
class WebhooksCommand extends BaseCommand
{
    protected $name        = 'auth:webhooks';
    protected $description = 'Retry, list or purge persisted webhook deliveries.';
    protected $usage       = 'auth:webhooks <retry|list|purge> [--limit <n>] [--status <status>] [--days <n>]';

    /**
     * @var array<string, string>
     */
    protected $arguments = [
        'action' => 'retry (send due deliveries), list (recent deliveries) or purge (old delivered/failed rows).',
    ];

    /**
     * @var array<string, string>
     */
    protected $options = [
        '--limit'  => 'retry: deliveries per run (default 100); list: rows shown (default 50).',
        '--status' => 'list: pending, failed or delivered.',
        '--days'   => 'purge: age in days (default AuthWebhooks::$retentionDays).',
    ];

    public function run(array $params): int
    {
        $action     = (string) ($params[0] ?? '');
        $dispatcher = service('webhookDispatcher');

        try {
            switch ($action) {
                case 'retry':
                    $result = $dispatcher->retryDue((int) ($params['limit'] ?? 100));
                    $this->write(sprintf(
                        'Webhook retry: %d delivered, %d rescheduled, %d failed permanently.',
                        $result['sent'],
                        $result['failed'],
                        $result['dead'],
                    ), 'green');

                    return 0;

                case 'list':
                    $status = isset($params['status']) ? (string) $params['status'] : null;
                    if ($status !== null && ! in_array($status, ['pending', 'failed', 'delivered'], true)) {
                        $this->error('Invalid --status value.');

                        return 1;
                    }

                    return $this->listDeliveries($dispatcher->recent($status, (int) ($params['limit'] ?? 50)));

                case 'purge':
                    $days    = (int) ($params['days'] ?? config('AuthWebhooks')->retentionDays);
                    $deleted = $dispatcher->purge(max(0, $days));
                    $this->write('Purged ' . $deleted . ' webhook deliveries older than ' . max(0, $days) . ' days.', 'green');

                    return 0;

                default:
                    $this->error('Usage: ' . $this->usage);

                    return 1;
            }
        } catch (Throwable $e) {
            $this->error('auth:webhooks failed: ' . $e->getMessage());

            return 1;
        }
    }

    /**
     * @param list<array<string, mixed>> $rows
     */
    protected function listDeliveries(array $rows): int
    {
        if ($rows === []) {
            $this->write('No webhook deliveries.', 'yellow');

            return 0;
        }

        foreach ($rows as $row) {
            $this->write(sprintf(
                '#%s  %-26s %-30s %-9s attempts=%s last=%s next=%s',
                $row['id'],
                $row['event_type'],
                (string) parse_url((string) $row['endpoint_url'], PHP_URL_HOST),
                $row['status'],
                $row['attempts'],
                (string) ($row['last_status'] ?? $row['last_error'] ?? '-'),
                (string) ($row['next_attempt_at'] ?? '-'),
            ));
        }

        return 0;
    }
}
