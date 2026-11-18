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
 * An OAuth 2.0 / OpenID Connect protocol error (RFC 6749 §4.1.2.1, §5.2).
 *
 * `getError()` is the registered error code sent to the client; the message is
 * a short, non-sensitive description safe to put in `error_description`.
 * `isRedirectable()` is false when the client or `redirect_uri` could not be
 * validated: such errors must never be sent to the redirect URI.
 */
class OidcException extends RuntimeException
{
    /**
     * Validated redirect target of a redirectable authorization error.
     */
    protected ?string $redirectUri = null;

    /**
     * The client's `state`, echoed in a redirected error.
     */
    protected ?string $state = null;

    public function __construct(
        protected string $error,
        string $description = '',
        protected int $status = 400,
        protected bool $redirectable = true,
    ) {
        parent::__construct($description);
    }

    /**
     * An error that must be shown to the user instead of redirected.
     */
    public static function notRedirectable(string $error, string $description): self
    {
        return new self($error, $description, 400, false);
    }

    /**
     * Client authentication failed (RFC 6749 §5.2): always HTTP 401.
     */
    public static function invalidClient(string $description = 'Client authentication failed.'): self
    {
        return new self('invalid_client', $description, 401, false);
    }

    /**
     * The provider is enabled but not correctly configured (fail closed).
     */
    public static function misconfigured(string $description): self
    {
        return new self('server_error', $description, 500, false);
    }

    /**
     * Attaches the already validated redirect URI and state.
     */
    public function withRedirect(string $redirectUri, ?string $state): static
    {
        $this->redirectUri = $redirectUri;
        $this->state       = $state;

        return $this;
    }

    /**
     * The validated redirect URI, when the error may be redirected.
     */
    public function getRedirectUri(): ?string
    {
        return $this->redirectable ? $this->redirectUri : null;
    }

    /**
     * The client's state to echo back.
     */
    public function getState(): ?string
    {
        return $this->state;
    }

    /**
     * The registered error code (`invalid_request`, `invalid_grant`, ...).
     */
    public function getError(): string
    {
        return $this->error;
    }

    /**
     * The HTTP status for direct (non-redirect) responses.
     */
    public function getStatus(): int
    {
        return $this->status;
    }

    /**
     * Whether the error may be returned to the client's redirect URI.
     */
    public function isRedirectable(): bool
    {
        return $this->redirectable;
    }
}
