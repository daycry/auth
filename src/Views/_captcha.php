<?php
/**
 * CAPTCHA widget partial. Rendered by captcha_widget($form) inside a <form>.
 *
 * @var string      $form        Protected form name
 * @var string      $provider    turnstile | hcaptcha | recaptcha_v2 | recaptcha_v3
 * @var string      $siteKey     Public site key (the secret key is never passed here)
 * @var string      $field       POST field the provider fills in
 * @var string      $action      Action bound to the form
 * @var string      $script      Provider script URL
 * @var string|null $widgetClass CSS class of the explicit widget (null for reCAPTCHA v3)
 */
$inputId = 'captcha-token-' . preg_replace('/[^A-Za-z0-9_-]/', '-', $form);
?>
<div class="auth-captcha mb-3" data-captcha-form="<?= esc($form, 'attr') ?>">
<?php if ($widgetClass !== null) : ?>
    <div class="<?= esc($widgetClass, 'attr') ?>" data-sitekey="<?= esc($siteKey, 'attr') ?>"<?php if ($provider === 'turnstile') : ?> data-action="<?= esc($action, 'attr') ?>"<?php endif ?>></div>
    <script src="<?= esc($script) ?>" async defer></script>
<?php else : ?>
    <input type="hidden" name="<?= esc($field, 'attr') ?>" id="<?= esc($inputId, 'attr') ?>" value="">
    <script src="<?= esc($script) ?>"></script>
    <script>
    (function () {
        var input = document.getElementById(<?= json_encode($inputId, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>);
        var form = input && input.form;
        if (!form) { return; }
        form.addEventListener('submit', function (event) {
            if (input.value !== '') { return; }
            event.preventDefault();
            var submitter = event.submitter || null;
            grecaptcha.ready(function () {
                grecaptcha.execute(<?= json_encode($siteKey, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>, {action: <?= json_encode($action, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>}).then(function (token) {
                    input.value = token;
                    if (typeof form.requestSubmit === 'function') {
                        form.requestSubmit(submitter);
                    } else {
                        if (submitter && submitter.name) {
                            var extra = document.createElement('input');
                            extra.type = 'hidden';
                            extra.name = submitter.name;
                            extra.value = submitter.value;
                            form.appendChild(extra);
                        }
                        form.submit();
                    }
                });
            });
        });
    })();
    </script>
<?php endif ?>
    <noscript><p class="text-danger small"><?= lang('AuthCompliance.captchaNoScript') ?></p></noscript>
</div>
