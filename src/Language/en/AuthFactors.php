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

    // SMS two-factor authentication
    'smsTitle'            => 'SMS verification',
    'smsNeedCode'         => 'Enter the code we text to your phone to finish signing in.',
    'smsSendPrompt'       => 'We will text a 6-digit code to {0}.',
    'smsSendCode'         => 'Send code',
    'smsEnterCode'        => 'Enter the 6-digit code sent to {0}.',
    'smsResend'           => 'Send a new code',
    'smsCodeMessage'      => '{0} is your verification code. It expires in {1} minutes. Never share it.',
    'smsCodeSent'         => 'We sent a verification code by SMS.',
    'smsInvalidCode'      => 'The code is invalid or has expired.',
    'smsInvalidPhone'     => 'Enter the phone number in international format, e.g. +15551234567.',
    'smsSendFailed'       => 'The SMS could not be sent. Try again later.',
    'smsResendTooSoon'    => 'Please wait {0} seconds before requesting another code.',
    'smsTooManyCodes'     => 'Too many codes were requested. Try again in an hour.',
    'smsNoPendingPhone'   => 'There is no phone number awaiting verification.',
    'smsNotEnrolled'      => 'No verified phone number is available for this account.',
    'smsPhoneTitle'       => 'SMS two-factor authentication',
    'smsRestrictedNotice' => 'Text-message codes are weaker than an authenticator app or a passkey (they can be intercepted or redirected by SIM swapping). Use SMS as a fallback.',
    'smsPhoneCurrent'     => 'Verified phone: {0}',
    'smsPhoneNone'        => 'No phone number is set up.',
    'smsPhoneLabel'       => 'Mobile phone number (international format)',
    'smsPhoneAdd'         => 'Add phone',
    'smsPhoneReplace'     => 'Replace phone',
    'smsPhoneRemove'      => 'Remove phone',
    'smsPhoneVerified'    => 'Your phone number is verified and now protects your sign-ins.',
    'smsPhoneRemoved'     => 'Your phone number has been removed.',

    // LDAP / Active Directory
    'ldapPasswordManaged' => 'This account signs in with your organization directory. Change or reset its password there.',
];
