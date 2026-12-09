<?php
/**
 * SMS 2FA phone enrolment (UserSecurityController::smsPhoneView()).
 *
 * @var string|null $verifiedPhone Masked verified phone
 * @var string|null $pendingPhone  Masked phone awaiting its code
 */
?>
<?= $this->extend(setting('Auth.views')['layout'] ?? 'Daycry\Auth\Views\layout') ?>

<?= $this->section('title') ?><?= esc(lang('AuthFactors.smsPhoneTitle')) ?><?= $this->endSection() ?>

<?= $this->section('main') ?>
<div class="container d-flex justify-content-center p-5">
    <div class="card col-12 col-md-6 shadow-sm">
        <div class="card-body">
            <h5 class="card-title mb-3"><?= esc(lang('AuthFactors.smsPhoneTitle')) ?></h5>

            <p class="text-muted small"><?= esc(lang('AuthFactors.smsRestrictedNotice')) ?></p>

            <?php if (session('error') !== null) : ?>
                <div class="alert alert-danger mb-3"><?= esc(session('error')) ?></div>
            <?php elseif (session('message') !== null) : ?>
                <div class="alert alert-success mb-3"><?= esc(session('message')) ?></div>
            <?php endif ?>

            <p>
                <?= $verifiedPhone !== null
                    ? esc(lang('AuthFactors.smsPhoneCurrent', [$verifiedPhone]))
                    : esc(lang('AuthFactors.smsPhoneNone')) ?>
            </p>

            <?php if ($pendingPhone !== null) : ?>
                <form action="<?= url_to('security-sms-verify') ?>" method="post" class="mb-3" autocomplete="off">
                    <?= csrf_field() ?>
                    <label for="sms_code" class="form-label"><?= esc(lang('AuthFactors.smsEnterCode', [$pendingPhone])) ?></label>
                    <input type="text" class="form-control mb-2" id="sms_code" name="code" inputmode="numeric"
                        autocomplete="one-time-code" minlength="6" maxlength="6" required>
                    <button type="submit" class="btn btn-primary"><?= esc(lang('Auth.confirm')) ?></button>
                </form>
                <form action="<?= url_to('security-sms-resend') ?>" method="post" class="mb-4">
                    <?= csrf_field() ?>
                    <button type="submit" class="btn btn-link btn-sm p-0"><?= esc(lang('AuthFactors.smsResend')) ?></button>
                </form>
            <?php endif ?>

            <form action="<?= url_to('security-sms-add') ?>" method="post" class="mb-4" autocomplete="off">
                <?= csrf_field() ?>
                <label for="phone" class="form-label"><?= esc(lang('AuthFactors.smsPhoneLabel')) ?></label>
                <input type="tel" class="form-control mb-2" id="phone" name="phone" placeholder="+15551234567"
                    autocomplete="tel" maxlength="32" required>
                <label for="sms_current_password" class="form-label small"><?= esc(lang('Auth.changePasswordCurrent')) ?></label>
                <input type="password" class="form-control mb-2" id="sms_current_password" name="current_password" autocomplete="current-password">
                <button type="submit" class="btn btn-outline-primary">
                    <?= esc(lang($verifiedPhone !== null ? 'AuthFactors.smsPhoneReplace' : 'AuthFactors.smsPhoneAdd')) ?>
                </button>
            </form>

            <?php if ($verifiedPhone !== null || $pendingPhone !== null) : ?>
                <form action="<?= url_to('security-sms-remove') ?>" method="post" autocomplete="off">
                    <?= csrf_field() ?>
                    <label for="sms_remove_password" class="form-label small"><?= esc(lang('Auth.changePasswordCurrent')) ?></label>
                    <input type="password" class="form-control mb-2" id="sms_remove_password" name="current_password" autocomplete="current-password">
                    <button type="submit" class="btn btn-outline-danger"><?= esc(lang('AuthFactors.smsPhoneRemove')) ?></button>
                </form>
            <?php endif ?>
        </div>
    </div>
</div>
<?= $this->endSection() ?>
