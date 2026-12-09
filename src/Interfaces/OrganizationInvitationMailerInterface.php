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

use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationInvitation;
use Daycry\Auth\Entities\User;

/**
 * Delivers organization invitation e-mails
 * (`service('organizationInvitationMailer')`).
 */
interface OrganizationInvitationMailerInterface
{
    /**
     * Sends the invitation link carrying $rawToken to the invited address.
     * Return true once the transport accepted the message.
     */
    public function send(Organization $organization, OrganizationInvitation $invitation, string $rawToken, ?User $inviter = null): bool;
}
