<?php
/**
 * SMS 2FA: enter the texted code (Sms2FA::handle() / verify()).
 *
 * @var string|null $maskedPhone Masked verified phone
 */
$maskedPhone ??= '';
?>
<?= $this->extend(setting('Auth.views')['layout'] ?? 'Daycry\Auth\Views\layout') ?>

<?= $this->section('title') ?><?= esc(lang('AuthFactors.smsTitle')) ?><?= $this->endSection() ?>

<?= $this->section('main') ?>
<div class="container d-flex justify-content-center p-5">
    <div class="card col-12 col-md-5 shadow-sm">
        <div class="card-body">
            <h5 class="card-title mb-4"><?= esc(lang('AuthFactors.smsTitle')) ?></h5>

            <?php if ($maskedPhone !== '') : ?>
                <p><?= esc(lang('AuthFactors.smsEnterCode', [$maskedPhone])) ?></p>
            <?php endif ?>

            <?php if (session('error') !== null) : ?>
                <div class="alert alert-danger"><?= esc(session('error')) ?></div>
            <?php endif ?>

            <form action="<?= url_to('auth-action-verify') ?>" method="post">
                <?= csrf_field() ?>

                <div class="mb-2">
                    <input type="text" class="form-control" name="token" placeholder="000000"
                        inputmode="numeric" autocomplete="one-time-code" minlength="6" maxlength="20" required autofocus>
                </div>

                <?php if (\Daycry\Auth\Authentication\Actions\AbstractAction::trustedDeviceOffered('sms_2fa')) : ?>
                    <div class="form-check small mb-3">
                        <input class="form-check-input" type="checkbox" id="trust_device" name="trust_device" value="1">
                        <label class="form-check-label" for="trust_device">
                            <?= esc(lang('AuthFactors.trustThisDevice', [\Daycry\Auth\Authentication\Actions\AbstractAction::trustedDeviceDays()])) ?>
                        </label>
                    </div>
                <?php endif ?>

                <div class="d-grid col-8 mx-auto m-3">
                    <button type="submit" class="btn btn-primary btn-block"><?= esc(lang('Auth.confirm')) ?></button>
                </div>
            </form>

            <form action="<?= url_to('auth-action-handle') ?>" method="post" class="text-center">
                <?= csrf_field() ?>
                <button type="submit" class="btn btn-link btn-sm"><?= esc(lang('AuthFactors.smsResend')) ?></button>
            </form>
        </div>
    </div>
</div>
<?= $this->endSection() ?>
