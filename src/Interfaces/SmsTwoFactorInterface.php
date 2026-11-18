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

use Daycry\Auth\Entities\User;
use Daycry\Auth\Result;

/**
 * SMS two-factor authentication: phone enrolment and one-time codes
 * (`service('smsTwoFactor')`).
 */
interface SmsTwoFactorInterface
{
    /**
     * Whether SMS 2FA is enabled (`AuthSecurity::$smsTwoFactorEnabled`).
     */
    public function isEnabled(): bool;

    /**
     * Normalizes $input to E.164 ("+34600111222"); null when invalid.
     */
    public function normalizePhone(string $input): ?string;

    /**
     * Masks a phone number for display (never shows more than the country
     * prefix and the last two digits).
     */
    public function mask(string $phoneNumber): string;

    /**
     * The verified phone of $user (E.164), or null.
     */
    public function verifiedPhone(User $user): ?string;

    /**
     * The phone awaiting verification (E.164), or null.
     */
    public function pendingPhone(User $user): ?string;

    /**
     * Whether $user has a verified phone (regardless of the global flag).
     */
    public function hasVerifiedPhone(User $user): bool;

    /**
     * Stores $phoneNumber as pending (replacing a previous pending one; a
     * verified phone stays active until the new one is verified) and texts it
     * a verification code. Fails on throttling or transport errors.
     */
    public function startEnrollment(User $user, string $phoneNumber): Result;

    /**
     * Texts a new code to the pending phone (throttled).
     */
    public function resendEnrollmentCode(User $user): Result;

    /**
     * Verifies the enrolment code; on success the pending phone becomes the
     * verified one.
     */
    public function confirmEnrollment(User $user, string $code): Result;

    /**
     * Removes every phone (verified and pending) and pending SMS codes.
     */
    public function removePhone(User $user): void;

    /**
     * Inserts the pending-login marker of the Sms2FA action (no code sent yet).
     */
    public function createLoginChallenge(User $user, string $message): void;

    /**
     * Texts a login code to the verified phone (throttled).
     */
    public function sendLoginCode(User $user): Result;

    /**
     * Checks a login code (single use, expiring, limited attempts).
     */
    public function verifyLoginCode(User $user, string $code): bool;
}
