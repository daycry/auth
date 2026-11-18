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

/**
 * A refused organization operation (an invariant or a guard, never a bug).
 * The message is safe to show to the acting user; the code is stable.
 */
class OrganizationException extends RuntimeException
{
    public const LAST_OWNER          = 1;
    public const OWNER_REQUIRED      = 2;
    public const UNKNOWN_ROLE        = 3;
    public const ALREADY_MEMBER      = 4;
    public const NOT_MEMBER          = 5;
    public const SLUG_TAKEN          = 6;
    public const INVALID_INPUT       = 7;
    public const INVITATION_INVALID  = 8;
    public const INVITATION_MISMATCH = 9;
    public const LIMIT_REACHED       = 10;

    public static function lastOwner(): self
    {
        return new self(lang('AuthOrganizations.lastOwner'), self::LAST_OWNER);
    }

    public static function ownerRequired(): self
    {
        return new self(lang('AuthOrganizations.ownerRequired'), self::OWNER_REQUIRED);
    }

    public static function unknownRole(string $role): self
    {
        return new self(lang('AuthOrganizations.unknownRole', [$role]), self::UNKNOWN_ROLE);
    }

    public static function alreadyMember(): self
    {
        return new self(lang('AuthOrganizations.alreadyMember'), self::ALREADY_MEMBER);
    }

    public static function notMember(): self
    {
        return new self(lang('AuthOrganizations.memberNotFound'), self::NOT_MEMBER);
    }

    public static function slugTaken(): self
    {
        return new self(lang('AuthOrganizations.slugTaken'), self::SLUG_TAKEN);
    }

    public static function invalidInput(): self
    {
        return new self(lang('AuthOrganizations.invalidInput'), self::INVALID_INPUT);
    }

    public static function invitationInvalid(): self
    {
        return new self(lang('AuthOrganizations.invitationInvalid'), self::INVITATION_INVALID);
    }

    public static function invitationMismatch(): self
    {
        return new self(lang('AuthOrganizations.invitationEmailMismatch'), self::INVITATION_MISMATCH);
    }

    public static function limitReached(string $key = 'limitReached'): self
    {
        return new self(lang('AuthOrganizations.' . $key), self::LIMIT_REACHED);
    }
}
