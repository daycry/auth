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

use CodeIgniter\Events\Events;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Libraries\Webhooks\WebhookPayloads;

/*
 * Library event listeners, auto-discovered by CodeIgniter's Events::initialize()
 * (module discovery of Config/Events.php). A Registrar cannot register
 * listeners — it only merges config arrays.
 */

// E-mail the user when a successful sign-in looks unusual. Runs only when both
// AuthSecurity::$suspiciousLoginAlerts and $securityNotificationEmails are on
// (SecurityNotifier checks them); the send is swallow-and-log.
Events::on('suspicious-login', static function (User $user, array $flags = [], string $ipAddress = '', string $userAgent = ''): void {
    service('securityNotifier')->suspiciousLogin($user, $flags, $ipAddress, $userAgent);
});

// Outbound webhooks (docs/28-webhooks.md). Each listener returns immediately
// while AuthWebhooks::$enabled is false; delivery never throws.
foreach (array_keys(WebhookPayloads::EVENTS) as $webhookEvent) {
    Events::on($webhookEvent, static function (...$args) use ($webhookEvent): void {
        WebhookPayloads::handle($webhookEvent, array_values($args));
    });
}
