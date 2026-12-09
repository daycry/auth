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

namespace Daycry\Auth\Enums;

enum IdentityType: string
{
    case EMAIL_PASSWORD = 'email_password';
    case ACCESS_TOKEN   = 'access_token';
    case MAGIC_LINK     = 'magic-link';
    case EMAIL_2FA      = 'email_2fa';
    case EMAIL_ACTIVATE = 'email_activate';
    case USERNAME       = 'username';
    case JWT            = 'jwt';
    case TOTP           = 'totp';
    case TOTP_SECRET    = 'totp_secret';
    case RESET_PASSWORD = 'reset_password';
    case JWT_REFRESH    = 'jwt_refresh';
    case EMAIL_CHANGE   = 'email_change';
    case ACCOUNT_DELETE = 'account_delete';
    case WEBAUTHN       = 'webauthn';
    case MAGIC_CODE     = 'magic_code';

    // Factors & credential sources (HMAC keys, SMS 2FA, LDAP)
    case HMAC_SHA256 = 'hmac_sha256';
    case PHONE       = 'phone';
    case SMS_2FA     = 'sms_2fa';
    case LDAP        = 'ldap';

    /**
     * Build the identity type string for a dynamic OAuth provider.
     *
     * OAuth providers cannot be enum cases because the set is user-defined.
     * This helper centralises the 'oauth_' prefix convention.
     */
    public static function oauthProvider(string $provider): string
    {
        return 'oauth_' . $provider;
    }

    /**
     * Build the identity type string of an enterprise SSO connection: the
     * IdP subject is unique per connection, never across connections.
     */
    public static function ssoConnection(string $connectionUuid): string
    {
        return 'sso_' . $connectionUuid;
    }
}
