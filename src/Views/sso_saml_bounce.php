<?php
/**
 * Re-posts a SAML response to the same ACS URL from this site, so the
 * browser sends the SameSite=Lax session cookie that binds the response to
 * the AuthnRequest started in this browser.
 *
 * @var string      $action       ACS URL
 * @var string      $samlResponse Posted SAMLResponse (escaped below)
 * @var string|null $relayState
 */
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="robots" content="noindex">
    <title><?= esc(lang('AuthOrganizations.ssoTitle')) ?></title>
</head>
<body onload="document.forms[0].submit()">
    <form method="post" action="<?= esc($action, 'attr') ?>">
        <input type="hidden" name="SAMLResponse" value="<?= esc($samlResponse, 'attr') ?>">
        <?php if ($relayState !== null) : ?>
            <input type="hidden" name="RelayState" value="<?= esc($relayState, 'attr') ?>">
        <?php endif ?>
        <input type="hidden" name="_sso_bounce" value="1">
        <button type="submit"><?= esc(lang('AuthOrganizations.ssoContinue')) ?></button>
    </form>
</body>
</html>
