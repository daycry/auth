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
    // CAPTCHA
    'captchaRequired'    => 'Please complete the security check.',
    'captchaFailed'      => 'The security check failed. Please try again.',
    'captchaUnavailable' => 'The security check could not be completed right now. Please try again in a moment.',
    'captchaNoScript'    => 'Please enable JavaScript to complete the security check.',

    // Consent / terms
    'consentLegend'       => 'Agreements',
    'consentAccept'       => 'I accept the {0}',
    'consentRead'         => 'read',
    'consentOptional'     => '(optional)',
    'consentRequired'     => 'You must accept the {0} to continue.',
    'consentTitle'        => 'Terms and consents',
    'consentIntro'        => 'Review the documents you have accepted. Untick an optional one to withdraw your consent.',
    'consentPending'      => 'Please review and accept the updated terms to continue.',
    'consentStillPending' => 'You must accept every required document to continue.',
    'consentVersion'      => 'version {0}',
    'consentRequiredNote' => 'Required documents cannot be withdrawn here. To stop using the service, delete your account from the security settings.',
    'consentSubmit'       => 'Save',
    'consentSaved'        => 'Your choices have been saved.',
    'featureDisabled'     => 'This feature is not enabled.',

    // Impersonation
    'impersonationDisabled'             => 'Impersonation is not enabled.',
    'impersonationNotAuthenticated'     => 'You must be signed in to impersonate a user.',
    'impersonationForbidden'            => 'You are not allowed to impersonate users.',
    'impersonationSelf'                 => 'You cannot impersonate yourself.',
    'impersonationTargetBanned'         => 'Banned users cannot be impersonated.',
    'impersonationTargetProtected'      => 'This user cannot be impersonated.',
    'impersonationNested'               => 'Stop the current impersonation first.',
    'impersonationNotInteractive'       => 'Sign in again with your credentials to impersonate a user.',
    'impersonationConfirmationRequired' => 'Confirm your identity to impersonate a user.',
    'impersonationStarted'              => 'You are now signed in as {0}.',
    'impersonationStopped'              => 'You are back to your own account.',
    'impersonationNotActive'            => 'You are not impersonating anyone.',
    'impersonationActionRefused'        => 'This action is not available while you are impersonating a user.',
    'impersonationBanner'               => 'You are signed in as {0} (impersonated by {1}).',
    'impersonationStop'                 => 'Return to my account',
];
