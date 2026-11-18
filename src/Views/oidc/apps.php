<?php
/**
 * Connected apps (OidcAppsController, view key `oidc_apps`).
 *
 * @var list<\Daycry\Auth\Entities\OidcConsent> $apps Active consents with client_id and client_name
 */
?>
<?= $this->extend(setting('Auth.views')['layout'] ?? 'Daycry\Auth\Views\layout') ?>

<?= $this->section('title') ?><?= esc(lang('AuthIdentityProvider.appsTitle')) ?><?= $this->endSection() ?>

<?= $this->section('main') ?>
<div class="container p-5">
    <h4 class="mb-3"><?= esc(lang('AuthIdentityProvider.appsTitle')) ?></h4>
    <p class="text-muted"><?= esc(lang('AuthIdentityProvider.appsIntro')) ?></p>

    <?php if (session('error') !== null) : ?>
        <div class="alert alert-danger"><?= esc(session('error')) ?></div>
    <?php elseif (session('message') !== null) : ?>
        <div class="alert alert-success"><?= esc(session('message')) ?></div>
    <?php endif ?>

    <?php if ($apps === []) : ?>
        <p><?= esc(lang('AuthIdentityProvider.appsEmpty')) ?></p>
    <?php else : ?>
        <ul class="list-group">
            <?php foreach ($apps as $app) : ?>
                <li class="list-group-item d-flex justify-content-between align-items-start">
                    <div>
                        <strong><?= esc((string) $app->client_name) ?></strong>
                        <div class="small text-muted"><?= esc(lang('AuthIdentityProvider.appsGranted', [$app->granted_at->format('Y-m-d')])) ?></div>
                        <div class="small"><?= esc(lang('AuthIdentityProvider.appsScopes')) ?>: <?= esc(implode(', ', $app->scopeList())) ?></div>
                    </div>
                    <form action="<?= url_to('oidc-apps-revoke', (string) $app->client_id) ?>" method="post">
                        <?= csrf_field() ?>
                        <button type="submit" class="btn btn-sm btn-outline-danger"><?= esc(lang('AuthIdentityProvider.appsRevoke')) ?></button>
                    </form>
                </li>
            <?php endforeach ?>
        </ul>
    <?php endif ?>
</div>
<?= $this->endSection() ?>
