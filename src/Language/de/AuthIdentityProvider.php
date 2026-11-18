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

// OpenID Connect provider (AuthIdentityProvider) language file
return [
    // Errors
    'errorTitle'           => 'Sign-in request failed',
    'unknownClient'        => 'The application is unknown or no longer allowed to use this sign-in.',
    'invalidRedirectUri'   => 'The application sent an invalid sign-in request, so you were not sent back to it.',
    'invalidRequest'       => 'The sign-in request is invalid.',
    'requestExpired'       => 'This sign-in request has expired. Please start again from the application.',
    'serverError'          => 'Sign-in with this site is temporarily unavailable.',
    'invalidLogoutRequest' => 'The sign-out request is invalid.',

    // Consent
    'consentTitle'       => 'Allow access?',
    'consentIntro'       => '{0} wants to access your account.',
    'consentSignedInAs'  => 'Signed in as {0}',
    'consentScopesIntro' => 'If you allow it, the application will be able to:',
    'scopeOpenid'        => 'Confirm who you are',
    'scopeProfile'       => 'See your basic profile (name and username)',
    'scopeEmail'         => 'See your e-mail address',
    'scopeOfflineAccess' => 'Keep access while you are not using it',
    'scopeCustom'        => 'Use the "{0}" permission',
    'consentAllow'       => 'Allow',
    'consentDeny'        => 'Deny',

    // RP-initiated logout
    'logoutTitle'         => 'Sign out',
    'logoutConfirm'       => 'Do you want to sign out of this site?',
    'logoutConfirmClient' => '{0} asked to sign you out.',
    'logoutSubmit'        => 'Sign out',
    'logoutCancel'        => 'Stay signed in',
    'logoutDone'          => 'You have been signed out.',

    // Connected apps (account page)
    'appsTitle'   => 'Connected apps',
    'appsIntro'   => 'Applications you allowed to use your account to sign you in.',
    'appsEmpty'   => 'No application has access to your account.',
    'appsGranted' => 'Allowed on {0}',
    'appsScopes'  => 'Access',
    'appsRevoke'  => 'Remove access',
    'appRevoked'  => 'Access removed. The application will have to ask again.',
    'appNotFound' => 'That application has no access to your account.',
];
