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
    // Organizations
    'disabled'          => 'Organizations are not enabled.',
    'notFound'          => 'Organization not found.',
    'forbidden'         => 'You do not have permission to do this in this organization.',
    'lastOwner'         => 'An organization must keep at least one owner.',
    'ownerRequired'     => 'Only an owner can grant, change or remove the owner role.',
    'unknownRole'       => 'Unknown organization role: {0}',
    'alreadyMember'     => 'This user is already a member of the organization.',
    'memberNotFound'    => 'Member not found.',
    'slugTaken'         => 'This organization identifier is already taken.',
    'invalidInput'      => 'The request contains invalid data.',
    'creationDisabled'  => 'You cannot create organizations.',
    'limitReached'      => 'You have reached the maximum number of organizations.',
    'invitationLimit'   => 'This organization has too many pending invitations.',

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
];
