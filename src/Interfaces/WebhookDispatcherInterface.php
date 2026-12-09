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

namespace Daycry\Auth\Interfaces;

/**
 * Outbound webhooks, bound as `service('webhookDispatcher')`.
 */
interface WebhookDispatcherInterface
{
    /**
     * Whether webhooks are enabled (listeners skip payload building otherwise).
     */
    public function isEnabled(): bool;

    /**
     * Sends an event to every subscribed endpoint. Must never throw: failures
     * are logged and persisted for retry.
     *
     * @param array<string, mixed> $data Event data (no secrets).
     */
    public function dispatch(string $type, array $data): void;

    /**
     * Retries the deliveries that are due.
     *
     * @return array{sent: int, failed: int, dead: int}
     */
    public function retryDue(int $limit = 100): array;

    /**
     * Deletes delivered and failed deliveries last updated more than $days ago.
     *
     * @return int Rows deleted.
     */
    public function purge(int $days): int;

    /**
     * Recent persisted deliveries, newest first.
     *
     * @return list<array<string, mixed>>
     */
    public function recent(?string $status = null, int $limit = 50): array;
}
