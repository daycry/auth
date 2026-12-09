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

namespace Daycry\Auth\Libraries;

use Daycry\Auth\Entities\Organization;
use Daycry\Auth\Entities\OrganizationInvitation;
use Daycry\Auth\Entities\User;
use Daycry\Auth\Interfaces\OrganizationInvitationMailerInterface;
use Daycry\Auth\Traits\Viewable;
use Throwable;

/**
 * Renders the invitation e-mail (`Auth::$views['organization-invitation-email']`)
 * and hands it to `service('emailDelivery')`. Delivery failures are logged
 * without the link and reported as false.
 */
class OrganizationInvitationMailer implements OrganizationInvitationMailerInterface
{
    use Viewable;

    public const DEFAULT_VIEW = '\Daycry\Auth\Views\Email\organization_invitation_email';

    public function send(Organization $organization, OrganizationInvitation $invitation, string $rawToken, ?User $inviter = null): bool
    {
        $views = (array) (setting('Auth.views') ?? []);
        $html  = $this->view($views['organization-invitation-email'] ?? self::DEFAULT_VIEW, [
            'organization' => $organization,
            'invitation'   => $invitation,
            'token'        => $rawToken,
            'link'         => $this->acceptUrl($rawToken),
            'inviter'      => $inviter,
        ]);

        try {
            return service('emailDelivery')->send(
                $invitation->email,
                lang('AuthOrganizations.invitationSubject', [$organization->name]),
                $html,
            );
        } catch (Throwable $e) {
            log_message('error', 'Organization invitation e-mail failed: {class}', ['class' => $e::class]);

            return false;
        }
    }

    /**
     * The link opened from the e-mail. Override to point at your own page.
     */
    protected function acceptUrl(string $rawToken): string
    {
        return url_to('organization-invitation-accept') . '?token=' . urlencode($rawToken);
    }
}
