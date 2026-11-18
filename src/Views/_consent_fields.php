<?php
/**
 * Consent checkboxes for the registration form (`consent-fields` view key).
 * Renders nothing when Auth::$consentDocuments is empty.
 */

use Daycry\Auth\Libraries\Consent\ConsentDocuments;

$documents = ConsentDocuments::all();
$old       = old('consent');
$old       = is_array($old) ? $old : [];
?>
<?php if ($documents !== []) : ?>
    <fieldset class="mb-4 auth-consent">
        <legend class="fs-6"><?= lang('AuthCompliance.consentLegend') ?></legend>
        <?php foreach ($documents as $id => $document) : ?>
            <div class="form-check">
                <input type="checkbox" class="form-check-input" id="consent-<?= esc($id, 'attr') ?>" name="consent[<?= esc($id, 'attr') ?>]" value="1"<?php if (! empty($old[$id])) : ?> checked<?php endif ?><?php if ($document['required']) : ?> required<?php endif ?>>
                <label class="form-check-label" for="consent-<?= esc($id, 'attr') ?>">
                    <?= lang('AuthCompliance.consentAccept', [esc($document['label'])]) ?>
                    <?php if ($document['url'] !== null) : ?>
                        (<a href="<?= esc($document['url']) ?>" target="_blank" rel="noopener"><?= lang('AuthCompliance.consentRead') ?></a>)
                    <?php endif ?>
                    <?php if (! $document['required']) : ?>
                        <span class="text-muted small"><?= lang('AuthCompliance.consentOptional') ?></span>
                    <?php endif ?>
                </label>
            </div>
        <?php endforeach ?>
    </fieldset>
<?php endif ?>
