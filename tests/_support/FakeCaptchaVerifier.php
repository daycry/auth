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

use Daycry\Auth\Interfaces\CaptchaVerifierInterface;
use Daycry\Auth\Result;

/**
 * Records verification calls and answers with a fixed outcome.
 *
 * @internal
 */
final class FakeCaptchaVerifier implements CaptchaVerifierInterface
{
    /**
     * @var list<array{token: string, ip: string|null, form: string}>
     */
    public array $calls = [];

    public function __construct(private readonly bool $success = true, private readonly string $reason = self::INVALID)
    {
    }

    public function verify(string $token, ?string $remoteIp, string $form): Result
    {
        $this->calls[] = ['token' => $token, 'ip' => $remoteIp, 'form' => $form];

        return $this->success
            ? new Result(['success' => true])
            : new Result(['success' => false, 'reason' => $this->reason]);
    }
}
