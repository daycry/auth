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
 * A SCIM protocol error (RFC 7644 §3.12): HTTP status + optional `scimType`.
 * The message is the `detail` sent to the provisioning client; it never
 * contains secrets or internal identifiers.
 */
class ScimException extends RuntimeException
{
    public function __construct(string $detail, int $status = 400, public readonly ?string $scimType = null)
    {
        parent::__construct($detail, $status);
    }

    public function status(): int
    {
        return $this->getCode();
    }

    public static function invalidSyntax(string $detail = 'The request body is not a valid SCIM message.'): self
    {
        return new self($detail, 400, 'invalidSyntax');
    }

    public static function invalidPath(string $detail = 'The attribute path is not supported.'): self
    {
        return new self($detail, 400, 'invalidPath');
    }

    public static function invalidValue(string $detail = 'An attribute value is invalid.'): self
    {
        return new self($detail, 400, 'invalidValue');
    }

    public static function invalidFilter(string $detail = 'The filter is not supported.'): self
    {
        return new self($detail, 400, 'invalidFilter');
    }

    public static function mutability(string $detail = 'The attribute cannot be modified.'): self
    {
        return new self($detail, 400, 'mutability');
    }

    public static function uniqueness(string $detail = 'The resource already exists.'): self
    {
        return new self($detail, 409, 'uniqueness');
    }

    public static function notFound(string $detail = 'Resource not found.'): self
    {
        return new self($detail, 404);
    }
}
