<?php
/**
 * OpenID Connect consent screen (OidcController, view key `oidc_consent`).
 *
 * @var string                            $requestId Opaque id of the pending authorization request
 * @var \Daycry\Auth\Entities\OidcClient  $client
 * @var list<string>                      $scopes    Scopes the application asks for
 * @var \Daycry\Auth\Entities\User        $user
 */
$scopeLabels = [
    'openid'         => lang('AuthIdentityProvider.scopeOpenid'),
    'profile'        => lang('AuthIdentityProvider.scopeProfile'),
    'email'          => lang('AuthIdentityProvider.scopeEmail'),
    'offline_access' => lang('AuthIdentityProvider.scopeOfflineAccess'),
];
?>
<?= $this->extend(setting('Auth.views')['layout'] ?? 'Daycry\Auth\Views\layout') ?>

<?= $this->section('title') ?><?= esc(lang('AuthIdentityProvider.consentTitle')) ?><?= $this->endSection() ?>

<?= $this->section('main') ?>
<div class="container d-flex justify-content-center p-5">
    <div class="card col-12 col-md-5 shadow-sm">
        <div class="card-body">
            <h5 class="card-title mb-3"><?= esc(lang('AuthIdentityProvider.consentTitle')) ?></h5>

            <p><?= esc(lang('AuthIdentityProvider.consentIntro', [$client->name])) ?></p>
            <p class="text-muted small"><?= esc(lang('AuthIdentityProvider.consentSignedInAs', [(string) ($user->email ?? $user->username)])) ?></p>

            <p class="mb-2"><?= esc(lang('AuthIdentityProvider.consentScopesIntro')) ?></p>
            <ul>
                <?php foreach ($scopes as $scope) : ?>
                    <li><?= esc($scopeLabels[$scope] ?? lang('AuthIdentityProvider.scopeCustom', [$scope])) ?></li>
                <?php endforeach ?>
            </ul>

            <form action="<?= url_to('oidc-consent') ?>" method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="request_id" value="<?= esc($requestId, 'attr') ?>">

                <div class="d-flex gap-2">
                    <button type="submit" name="decision" value="allow" class="btn btn-primary flex-fill"><?= esc(lang('AuthIdentityProvider.consentAllow')) ?></button>
                    <button type="submit" name="decision" value="deny" class="btn btn-outline-secondary flex-fill"><?= esc(lang('AuthIdentityProvider.consentDeny')) ?></button>
                </div>
            </form>
        </div>
    </div>
</div>
<?= $this->endSection() ?>
