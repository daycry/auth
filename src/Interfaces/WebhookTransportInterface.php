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

use Throwable;

/**
 * Sends one webhook HTTP request. Implementations must not follow redirects
 * and should connect to $pinnedIp (the address the SSRF guard vetted).
 */
interface WebhookTransportInterface
{
    /**
     * POSTs $body and returns the HTTP status code.
     *
     * @param array<string, string> $headers
     *
     * @throws Throwable On network errors and timeouts.
     */
    public function send(string $url, string $body, array $headers, ?string $pinnedIp, float $timeout, float $connectTimeout): int;
}
