<?php
/**
 * OpenID Connect RP-initiated logout (OidcController, view key `oidc_logout`).
 *
 * @var string|null                           $logoutId Opaque id of the logout awaiting confirmation
 * @var \Daycry\Auth\Entities\OidcClient|null $client   Requesting application, when known
 * @var bool                                  $done     True once the user is signed out
 */
?>
<?= $this->extend(setting('Auth.views')['layout'] ?? 'Daycry\Auth\Views\layout') ?>

<?= $this->section('title') ?><?= esc(lang('AuthIdentityProvider.logoutTitle')) ?><?= $this->endSection() ?>

<?= $this->section('main') ?>
<div class="container d-flex justify-content-center p-5">
    <div class="card col-12 col-md-5 shadow-sm">
        <div class="card-body">
            <h5 class="card-title mb-3"><?= esc(lang('AuthIdentityProvider.logoutTitle')) ?></h5>

            <?php if ($done) : ?>
                <div class="alert alert-success mb-0"><?= esc(lang('AuthIdentityProvider.logoutDone')) ?></div>
            <?php else : ?>
                <?php if ($client !== null) : ?>
                    <p><?= esc(lang('AuthIdentityProvider.logoutConfirmClient', [$client->name])) ?></p>
                <?php endif ?>
                <p><?= esc(lang('AuthIdentityProvider.logoutConfirm')) ?></p>

                <form action="<?= url_to('oidc-logout-confirm') ?>" method="post">
                    <?= csrf_field() ?>
                    <input type="hidden" name="logout_request" value="<?= esc((string) $logoutId, 'attr') ?>">

                    <div class="d-flex gap-2">
                        <button type="submit" name="decision" value="logout" class="btn btn-primary flex-fill"><?= esc(lang('AuthIdentityProvider.logoutSubmit')) ?></button>
                        <button type="submit" name="decision" value="stay" class="btn btn-outline-secondary flex-fill"><?= esc(lang('AuthIdentityProvider.logoutCancel')) ?></button>
                    </div>
                </form>
            <?php endif ?>
        </div>
    </div>
</div>
<?= $this->endSection() ?>
