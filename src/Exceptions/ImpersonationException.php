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

/**
 * An impersonation could not be started. `$reasonCode` is stable and safe to
 * return to API clients; the message is translated.
 */
class ImpersonationException extends AuthorizationException
{
    public const DISABLED              = 'disabled';
    public const NOT_AUTHENTICATED     = 'not_authenticated';
    public const NESTED                = 'nested';
    public const NOT_INTERACTIVE       = 'not_interactive';
    public const FORBIDDEN             = 'forbidden';
    public const CONFIRMATION_REQUIRED = 'confirmation_required';
    public const SELF                  = 'self';
    public const TARGET_BANNED         = 'target_banned';
    public const TARGET_PROTECTED      = 'target_protected';

    /**
     * Reason code => AuthCompliance language key.
     */
    private const MESSAGES = [
        self::DISABLED              => 'impersonationDisabled',
        self::NOT_AUTHENTICATED     => 'impersonationNotAuthenticated',
        self::NESTED                => 'impersonationNested',
        self::NOT_INTERACTIVE       => 'impersonationNotInteractive',
        self::FORBIDDEN             => 'impersonationForbidden',
        self::CONFIRMATION_REQUIRED => 'impersonationConfirmationRequired',
        self::SELF                  => 'impersonationSelf',
        self::TARGET_BANNED         => 'impersonationTargetBanned',
        self::TARGET_PROTECTED      => 'impersonationTargetProtected',
    ];

    /**
     * One of the class constants.
     */
    public string $reasonCode = self::FORBIDDEN;

    public static function because(string $reasonCode): self
    {
        $exception             = new self(lang('AuthCompliance.' . (self::MESSAGES[$reasonCode] ?? self::MESSAGES[self::FORBIDDEN])));
        $exception->reasonCode = isset(self::MESSAGES[$reasonCode]) ? $reasonCode : self::FORBIDDEN;
        $exception->authorized = false;

        return $exception;
    }
}
