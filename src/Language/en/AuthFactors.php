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

return [
    // Single-factor password length profile (NIST SP 800-63B-4)
    'errorPasswordLengthSingleFactor' => 'Passwords must be at least {0} characters long while the account is protected by the password alone. Enable a second factor (authenticator app, passkey or SMS) to use a shorter password.',

    // Trusted devices (every 2FA action)
    'trustThisDevice' => 'Trust this device for {0} days',

    // HMAC-SHA256 request signing
    'hmacInvalidSignature' => 'Invalid or expired request signature.',
];
