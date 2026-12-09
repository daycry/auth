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

// Organizations, enterprise SSO and SCIM: newly added, pending translation.
return [
    // Organizations
    'disabled'         => 'Organizations are not enabled.',
    'notFound'         => 'Organization not found.',
    'forbidden'        => 'You do not have permission to do this in this organization.',
    'lastOwner'        => 'An organization must keep at least one owner.',
    'ownerRequired'    => 'Only an owner can grant, change or remove the owner role.',
    'unknownRole'      => 'Unknown organization role: {0}',
    'alreadyMember'    => 'This user is already a member of the organization.',
    'memberNotFound'   => 'Member not found.',
    'slugTaken'        => 'This organization identifier is already taken.',
    'invalidInput'     => 'The request contains invalid data.',
    'creationDisabled' => 'You cannot create organizations.',
    'limitReached'     => 'You have reached the maximum number of organizations.',
    'invitationLimit'  => 'This organization has too many pending invitations.',

    // Invitations
    'invitationInvalid'       => 'This invitation is invalid or has expired.',
    'invitationEmailMismatch' => 'Sign in with the invited e-mail address to accept this invitation.',
    'invitationAccepted'      => 'You have joined {0}.',
    'invitationSendFailed'    => 'The invitation e-mail could not be sent.',
    'invitationSubject'       => 'You have been invited to join {0}',
    'invitationBody'          => '{0} has invited you to join the organization {1} with the role "{2}".',
    'invitationSomeone'       => 'Someone',
    'invitationButton'        => 'Accept invitation',
    'invitationExpires'       => 'This invitation expires on {0}.',
    'invitationIgnore'        => 'If you were not expecting this invitation, you can ignore this e-mail.',

    // Enterprise SSO
    'ssoTitle'           => 'Single sign-on',
    'ssoIntro'           => 'Enter your work e-mail address to continue with your organization\'s sign-in page.',
    'ssoContinue'        => 'Continue',
    'ssoUnavailable'     => 'Single sign-on is not available for this address. Sign in with your password instead.',
    'ssoFailed'          => 'Single sign-on failed. Please try again.',
    'ssoRequired'        => 'Your organization requires single sign-on. Use "Sign in with SSO" to continue.',
    'ssoNotProvisioned'  => 'Your account is not enabled for this organization. Contact your administrator.',
    'ssoSuspended'       => 'Your access to this organization is suspended. Contact your administrator.',
    'ssoSamlUnavailable' => 'SAML single sign-on is not installed on this server.',
];
