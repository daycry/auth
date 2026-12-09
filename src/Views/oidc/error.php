<?php
/**
 * OpenID Connect error page (OidcController, view key `oidc_error`). Shown
 * instead of redirecting when the client or redirect URI cannot be trusted.
 *
 * @var string $error   OAuth error code
 * @var string $message Human-readable explanation
 */
?>
<?= $this->extend(setting('Auth.views')['layout'] ?? 'Daycry\Auth\Views\layout') ?>

<?= $this->section('title') ?><?= esc(lang('AuthIdentityProvider.errorTitle')) ?><?= $this->endSection() ?>

<?= $this->section('main') ?>
<div class="container d-flex justify-content-center p-5">
    <div class="card col-12 col-md-5 shadow-sm border-danger">
        <div class="card-body">
            <h5 class="card-title mb-3 text-danger"><?= esc(lang('AuthIdentityProvider.errorTitle')) ?></h5>
            <p><?= esc($message) ?></p>
            <p class="text-muted small mb-0"><code><?= esc($error) ?></code></p>
        </div>
    </div>
</div>
<?= $this->endSection() ?>
