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

namespace Daycry\Auth\Exceptions;

use CodeIgniter\Exceptions\RuntimeException;
use Config\Services;

/**
 * HTTP 429: a rate limit or the invalid-attempts limit was reached.
 */
class FailTooManyRequestsException extends RuntimeException
{
    protected $code = 429;

    /**
     * Whether the request counts as authorized in the request log.
     *
     * An instance property, like the other auth exceptions: `ExceptionHandler`
     * reads `$ex->authorized`, and a static property there raised an
     * ErrorException that turned every 429 into a 500.
     */
    public bool $authorized = true;

    public static function forApiKeyLimit(string $key): self
    {
        $parser = Services::parser();

        return self::unauthorized($parser->setData(['key' => $key])->renderString(lang('Auth.textRestApiKeyTimeLimit')));
    }

    public static function forInvalidAttemptsLimit(): self
    {
        return self::unauthorized(lang('Auth.throttled'));
    }

    public static function forIpAddressTimeLimit(): self
    {
        return self::unauthorized(lang('Auth.textRestIpAddressTimeLimit'));
    }

    private static function unauthorized(string $message): self
    {
        $exception             = new self($message);
        $exception->authorized = false;

        return $exception;
    }
}
