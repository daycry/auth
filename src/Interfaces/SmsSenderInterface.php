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
 * SMS transport used by SMS two-factor authentication
 * (`service('smsSender')`). The library ships no transport: bind your
 * provider (Twilio, Vonage, AWS SNS, ...) by overriding the service.
 */
interface SmsSenderInterface
{
    /**
     * Sends $message to $phoneNumber (E.164, e.g. "+34600111222").
     * Return true once the provider accepted the message, false on failure.
     * Never log the message body: it contains a one-time code.
     */
    public function send(string $phoneNumber, string $message): bool;
}
