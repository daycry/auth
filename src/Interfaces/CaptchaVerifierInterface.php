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

namespace Daycry\Auth\Interfaces;

use Daycry\Auth\Result;

/**
 * Verifies a CAPTCHA token submitted with a protected form.
 *
 * Bound to `service('captchaVerifier')`. Implementations must fail closed:
 * any doubt (missing token, provider error, unexpected payload) is a failure
 * unless the application explicitly opted into fail-open for provider
 * outages.
 */
interface CaptchaVerifierInterface
{
    /**
     * No token was submitted.
     */
    public const MISSING = 'captcha_missing';

    /**
     * The provider rejected the token (or the token is malformed).
     */
    public const INVALID = 'captcha_invalid';

    /**
     * reCAPTCHA v3: the score is below AuthSecurity::$captcha['minScore'].
     */
    public const LOW_SCORE = 'captcha_score';

    /**
     * reCAPTCHA v3: the token was issued for another action (form).
     */
    public const WRONG_ACTION = 'captcha_action';

    /**
     * The token was solved on a host other than the expected one.
     */
    public const WRONG_HOSTNAME = 'captcha_hostname';

    /**
     * The provider could not be reached or answered unexpectedly.
     */
    public const UNAVAILABLE = 'captcha_unavailable';

    /**
     * The CAPTCHA configuration is incomplete (unknown provider, no secret).
     */
    public const MISCONFIGURED = 'captcha_misconfigured';

    /**
     * Verifies $token for the protected $form.
     *
     * @param string      $token    Raw token posted by the widget
     * @param string|null $remoteIp Client IP (forwarded to the provider when known)
     * @param string      $form     Protected form: login, register, magic-link, password-reset or an app-defined name
     *
     * @return Result `isOK()` on success; on failure `reason()` holds one of the
     *                constants of this interface (never the token itself).
     */
    public function verify(string $token, ?string $remoteIp, string $form): Result;
}
