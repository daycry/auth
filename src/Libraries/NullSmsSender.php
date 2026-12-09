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

namespace Daycry\Auth\Libraries;

use Daycry\Auth\Interfaces\SmsSenderInterface;

/**
 * Default `smsSender` binding: refuses to send. SMS two-factor
 * authentication needs an application-provided transport; until one is bound,
 * every send fails and a configuration error is logged.
 */
class NullSmsSender implements SmsSenderInterface
{
    /**
     * Always false: no SMS transport is configured.
     */
    public function send(string $phoneNumber, string $message): bool
    {
        log_message(
            'error',
            'SMS two-factor authentication is enabled but no SMS transport is configured: override service(\'smsSender\') with a Daycry\Auth\Interfaces\SmsSenderInterface implementation.',
        );

        return false;
    }
}
