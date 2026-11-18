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

namespace Daycry\Auth\Config;

use CodeIgniter\Config\BaseConfig;

/**
 * Outbound, HMAC-signed webhooks for account lifecycle events
 * (docs/28-webhooks.md). Disabled by default.
 */
class AuthWebhooks extends BaseConfig
{
    /**
     * Master switch. While false no request is sent and nothing is stored.
     */
    public bool $enabled = false;

    /**
     * Receivers. `events` is `'*'` or a list of webhook types (`user.login`,
     * `user.banned`, ...); `secret` signs the requests (keep it in .env).
     *
     * Each entry: `url` (string), `secret` (string), `events` (list of types
     * or '*', default '*'), `enabled` (bool, default true). Entries are
     * validated at delivery time.
     *
     * @var list<array<string, mixed>>
     */
    public array $endpoints = [];

    /**
     * Per-attempt total and connect timeouts in seconds. The first attempt
     * runs inside the request that fired the event, so keep them short.
     */
    public float $timeout = 3.0;

    public float $connectTimeout = 2.0;

    /**
     * Total attempts per delivery, including the first one.
     */
    public int $maxAttempts = 6;

    /**
     * Seconds to wait before retry n (1-based); the last value repeats.
     *
     * @var list<int>
     */
    public array $backoff = [60, 300, 1800, 7200, 21600];

    /**
     * Allow plain-HTTP endpoints (development only).
     */
    public bool $allowHttp = false;

    /**
     * Allow loopback, private, link-local and reserved destinations. Leave
     * false unless the receiver really lives on an internal network.
     */
    public bool $allowPrivateNetworks = false;

    /**
     * Add raw client IP addresses to payloads that have one.
     */
    public bool $includeIpAddress = false;

    /**
     * Add username, e-mail, failed-login identifiers and user agents.
     */
    public bool $includePersonalData = false;

    /**
     * Dot paths removed from every payload `data` (e.g. `token.scopes`).
     *
     * @var list<string>
     */
    public array $redact = [];

    /**
     * Default age in days for `php spark auth:webhooks purge`.
     */
    public int $retentionDays = 30;
}
