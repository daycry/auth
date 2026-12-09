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

use RuntimeException;
use Throwable;

/**
 * A refused or failed enterprise SSO step. The message is safe to show to the
 * user (generic); `reason` carries the technical cause for logs only.
 */
class SsoException extends RuntimeException
{
    public function __construct(string $message, public readonly string $reason = '', ?Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }

    /**
     * The generic sign-in failure shown to users.
     */
    public static function failed(string $reason, ?Throwable $previous = null): self
    {
        return new self(lang('AuthOrganizations.ssoFailed'), $reason, $previous);
    }

    /**
     * A refusal whose message the user should see (banned, not provisioned...).
     */
    public static function refused(string $message, string $reason): self
    {
        return new self($message, $reason);
    }

    /**
     * Invalid connection configuration (operator error).
     */
    public static function invalidConfig(string $reason): self
    {
        return new self('Invalid SSO connection configuration: ' . $reason, $reason);
    }

    /**
     * SAML support is not installed.
     */
    public static function samlUnavailable(): self
    {
        return new self(lang('AuthOrganizations.ssoSamlUnavailable'), 'onelogin/php-saml is not installed');
    }
}
