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

use Daycry\Auth\Authentication\Services\DeviceSessionRecorder;

/**
 * Device-session recorder with a controllable PHP session id (PHPUnit cannot
 * start or regenerate a real session once output was sent).
 */
final class FixedSessionIdDeviceSessionRecorder extends DeviceSessionRecorder
{
    public function __construct(public string $sessionId)
    {
    }

    protected function currentSessionId(): string
    {
        return $this->sessionId;
    }
}
