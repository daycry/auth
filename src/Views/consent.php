<?= $this->extend(config('Auth')->views['layout']) ?>

<?= $this->section('title') ?><?= lang('AuthCompliance.consentTitle') ?> <?= $this->endSection() ?>

<?= $this->section('main') ?>
<?php
/**
 * Consent review / re-acceptance page (`consent` view key).
 *
 * @var array<string, array{version: string, required: bool, url: string|null, label: string, accepted: bool}> $documents
 * @var list<string>                                                                                          $pending
 * @var bool                                                                                                  $impersonating
 */
?>
    <div class="container d-flex justify-content-center p-5">
        <div class="card col-12 col-md-7 shadow-sm">
            <div class="card-body">
                <h5 class="card-title mb-4"><?= lang('AuthCompliance.consentTitle') ?></h5>

                <?php if (session('error') !== null) : ?>
                    <div class="alert alert-danger" role="alert"><?= esc(session('error')) ?></div>
                <?php endif ?>
                <?php if (session('message') !== null) : ?>
                    <div class="alert alert-success" role="alert"><?= esc(session('message')) ?></div>
                <?php endif ?>

                <p><?= $pending === [] ? lang('AuthCompliance.consentIntro') : lang('AuthCompliance.consentPending') ?></p>

                <form action="<?= url_to('consent-action') ?>" method="post">
                    <?= csrf_field() ?>

                    <?php foreach ($documents as $id => $document) : ?>
                        <div class="form-check mb-2">
                            <input type="checkbox" class="form-check-input" id="consent-<?= esc($id, 'attr') ?>" name="consent[<?= esc($id, 'attr') ?>]" value="1"
                                <?php if ($document['accepted']) : ?> checked<?php endif ?>
                                <?php if ($document['required'] && $document['accepted']) : ?> disabled<?php endif ?>>
                            <?php if ($document['required'] && $document['accepted']) : ?>
                                <input type="hidden" name="consent[<?= esc($id, 'attr') ?>]" value="1">
                            <?php endif ?>
                            <label class="form-check-label" for="consent-<?= esc($id, 'attr') ?>">
                                <?= lang('AuthCompliance.consentAccept', [esc($document['label'])]) ?>
                                <span class="text-muted small">(<?= lang('AuthCompliance.consentVersion', [esc($document['version'])]) ?>)</span>
                                <?php if ($document['url'] !== null) : ?>
                                    <a href="<?= esc($document['url']) ?>" target="_blank" rel="noopener"><?= lang('AuthCompliance.consentRead') ?></a>
                                <?php endif ?>
                                <?php if (! $document['required']) : ?>
                                    <span class="text-muted small"><?= lang('AuthCompliance.consentOptional') ?></span>
                                <?php endif ?>
                            </label>
                        </div>
                    <?php endforeach ?>

                    <p class="small text-muted mt-3"><?= lang('AuthCompliance.consentRequiredNote') ?></p>

                    <div class="d-grid col-12 col-md-8 mx-auto m-3">
                        <button type="submit" class="btn btn-primary btn-block"<?php if ($impersonating) : ?> disabled<?php endif ?>><?= lang('AuthCompliance.consentSubmit') ?></button>
                    </div>
                </form>
            </div>
        </div>
    </div>
<?= $this->endSection() ?>
