<?= $this->extend(setting('Auth.views')['layout']) ?>
<?= $this->section('main') ?>
<h3><?= lang('Auth.webauthn2faTitle') ?></h3>
<?php if (session('error')): ?><div class="alert alert-danger"><?= esc(session('error')) ?></div><?php endif; ?>
<form id="webauthn-2fa-form" action="<?= site_url('auth/a/verify') ?>" method="post">
    <?= csrf_field() ?>
    <input type="hidden" name="credential" id="webauthn-credential">
    <p><?= lang('Auth.webauthn2faPrompt') ?></p>
    <?php if (\Daycry\Auth\Authentication\Actions\AbstractAction::trustedDeviceOffered('webauthn')) : ?>
        <div class="form-check small mb-3">
            <input class="form-check-input" type="checkbox" id="trust_device" name="trust_device" value="1">
            <label class="form-check-label" for="trust_device">
                <?= esc(lang('AuthFactors.trustThisDevice', [\Daycry\Auth\Authentication\Actions\AbstractAction::trustedDeviceDays()])) ?>
            </label>
        </div>
    <?php endif ?>
    <button type="button" id="webauthn-2fa-start"><?= lang('Auth.webauthn2faStart') ?></button>
</form>
<form action="<?= site_url('auth/a/verify') ?>" method="post" class="mt-4">
    <?= csrf_field() ?>
    <label for="passkey-recovery-code"><?= esc(lang('Auth.recoveryCode')) ?></label>
    <input name="recovery_code" id="passkey-recovery-code" type="text" autocomplete="off" required>
    <?php if (\Daycry\Auth\Authentication\Actions\AbstractAction::trustedDeviceOffered('webauthn')) : ?>
        <div class="form-check small mb-3">
            <input class="form-check-input" type="checkbox" id="trust_device_recovery" name="trust_device" value="1">
            <label class="form-check-label" for="trust_device_recovery">
                <?= esc(lang('AuthFactors.trustThisDevice', [\Daycry\Auth\Authentication\Actions\AbstractAction::trustedDeviceDays()])) ?>
            </label>
        </div>
    <?php endif ?>
    <button type="submit"><?= esc(lang('Auth.confirm')) ?></button>
</form>
<?= $this->include('\Daycry\Auth\Views\_webauthn_js') ?>
<script>
document.getElementById('webauthn-2fa-start').addEventListener('click', async () => {
    try {
        const assertion = await window.AuthWebAuthn.assert('<?= site_url('webauthn/2fa/options') ?>');
        document.getElementById('webauthn-credential').value = JSON.stringify(assertion);
        // The options POST rotated the CSRF token; sync the form's hidden
        // csrf_field() so the final form submit is accepted.
        const csrfInput = document.querySelector('#webauthn-2fa-form input[name="<?= csrf_token() ?>"]');
        if (csrfInput) { csrfInput.value = window.AuthWebAuthn.csrfHash(); }
        document.getElementById('webauthn-2fa-form').submit();
    } catch (e) { alert(e.message); }
});
</script>
<?= $this->endSection() ?>
