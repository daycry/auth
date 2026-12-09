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

namespace Tests\Support;

use Daycry\Auth\Interfaces\WebhookTransportInterface;
use RuntimeException;

/**
 * Records webhook requests instead of sending them.
 */
final class FakeWebhookTransport implements WebhookTransportInterface
{
    /**
     * @var list<array{url: string, body: string, headers: array<string, string>, ip: string|null, timeout: float}>
     */
    public array $requests = [];

    /**
     * Status codes returned in order; the last one repeats. `0` throws.
     *
     * @var list<int>
     */
    public array $statuses = [200];

    /**
     * {@inheritDoc}
     */
    public function send(string $url, string $body, array $headers, ?string $pinnedIp, float $timeout, float $connectTimeout): int
    {
        $this->requests[] = ['url' => $url, 'body' => $body, 'headers' => $headers, 'ip' => $pinnedIp, 'timeout' => $timeout];
        $status           = count($this->statuses) > 1 ? array_shift($this->statuses) : $this->statuses[0];

        if ($status === 0) {
            throw new RuntimeException('Operation timed out after 3000 milliseconds');
        }

        return $status;
    }
}
