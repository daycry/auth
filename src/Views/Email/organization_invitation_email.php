<?php
/**
 * Organization invitation e-mail.
 *
 * @var Daycry\Auth\Entities\Organization           $organization
 * @var Daycry\Auth\Entities\OrganizationInvitation $invitation
 * @var Daycry\Auth\Entities\User|null              $inviter
 * @var string                                      $link
 */
$inviterName = $inviter !== null ? (string) ($inviter->username ?? $inviter->email ?? '') : '';
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= esc(lang('AuthOrganizations.invitationSubject', [(string) $organization->name])) ?></title>
</head>
<body style="font-family: Helvetica, Arial, sans-serif; color: #222; line-height: 1.5;">
    <p><?= esc(lang('AuthOrganizations.invitationBody', [$inviterName !== '' ? $inviterName : lang('AuthOrganizations.invitationSomeone'), (string) $organization->name, (string) $invitation->role])) ?></p>

    <table role="presentation" border="0" cellpadding="0" cellspacing="0" style="border-radius: 6px; border-collapse: separate !important;">
        <tbody>
            <tr>
                <td style="line-height: 24px; font-size: 16px; border-radius: 6px; margin: 0;" align="center" bgcolor="#0d6efd">
                    <a href="<?= esc($link) ?>" style="color: #ffffff; font-size: 16px; text-decoration: none; border-radius: 6px; line-height: 20px; display: inline-block; white-space: nowrap; background-color: #0d6efd; padding: 8px 12px; border: 1px solid #0d6efd;"><?= esc(lang('AuthOrganizations.invitationButton')) ?></a>
                </td>
            </tr>
        </tbody>
    </table>

    <p><?= esc(lang('AuthOrganizations.invitationExpires', [(string) $invitation->expires_at])) ?></p>

    <p style="font-size: 12px; color: #888;"><?= esc(lang('AuthOrganizations.invitationIgnore')) ?></p>
</body>
</html>
