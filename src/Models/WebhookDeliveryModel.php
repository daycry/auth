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

/**
 * Persisted webhook deliveries (failed first attempts and their retries).
 *
 * `status`: `pending` (will be retried at `next_attempt_at`), `delivered`,
 * `failed` (attempts exhausted or destination refused).
 */
class WebhookDeliveryModel extends BaseModel
{
    public const STATUS_PENDING   = 'pending';
    public const STATUS_DELIVERED = 'delivered';
    public const STATUS_FAILED    = 'failed';

    protected $primaryKey     = 'id';
    protected $returnType     = 'array';
    protected $useSoftDeletes = false;
    protected $allowedFields  = [
        'event_id',
        'event_type',
        'endpoint_url',
        'payload',
        'status',
        'attempts',
        'last_status',
        'last_error',
        'next_attempt_at',
        'delivered_at',
        'created_at',
        'updated_at',
    ];
    protected $useTimestamps = false;

    protected function initialize(): void
    {
        parent::initialize();

        $this->table = $this->tables['webhook_deliveries'] ?? 'auth_webhook_deliveries';
    }
}
