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

use CodeIgniter\Config\Services;
use Daycry\Auth\Interfaces\SmsSenderInterface;

/**
 * Test SMS transport: records every message instead of sending it.
 */
final class CapturingSmsSender implements SmsSenderInterface
{
    /**
     * @var list<array{to: string, message: string}>
     */
    public array $sent = [];

    public bool $accept = true;

    /**
     * Binds a fresh instance as service('smsSender') and returns it.
     */
    public static function install(): self
    {
        $sender = new self();
        Services::injectMock('smsSender', $sender);

        return $sender;
    }

    public function send(string $phoneNumber, string $message): bool
    {
        $this->sent[] = ['to' => $phoneNumber, 'message' => $message];

        return $this->accept;
    }

    /**
     * The 6-digit code of the last message.
     */
    public function lastCode(): string
    {
        $last = end($this->sent);

        return $last !== false && preg_match('/\b(\d{6})\b/', $last['message'], $m) === 1 ? $m[1] : '';
    }
}
