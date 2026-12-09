<?= $this->extend(config('Auth')->views['layout']) ?>

<?= $this->section('title') ?><?= esc(lang('AuthOrganizations.ssoTitle')) ?> <?= $this->endSection() ?>

<?= $this->section('main') ?>

<div class="container d-flex justify-content-center p-5">
    <div class="card col-12 col-md-5 shadow-sm">
        <div class="card-body">
            <h5 class="card-title mb-4"><?= esc(lang('AuthOrganizations.ssoTitle')) ?></h5>

            <?php if (session('error') !== null) : ?>
                <div class="alert alert-danger" role="alert"><?= esc(session('error')) ?></div>
            <?php endif ?>
            <?php if (session('message') !== null) : ?>
                <div class="alert alert-info" role="alert"><?= esc(session('message')) ?></div>
            <?php endif ?>

            <p><?= esc(lang('AuthOrganizations.ssoIntro')) ?></p>

            <form action="<?= url_to('sso-login-action') ?>" method="post">
                <?= csrf_field() ?>

                <div class="form-floating mb-2">
                    <input type="email" class="form-control" id="floatingSsoEmail" name="email" autocomplete="email" placeholder="<?= esc(lang('Auth.email'), 'attr') ?>"
                           value="<?= esc((string) old('email'), 'attr') ?>" required>
                    <label for="floatingSsoEmail"><?= esc(lang('Auth.email')) ?></label>
                </div>

                <div class="d-grid col-12 col-md-8 mx-auto m-3">
                    <button type="submit" class="btn btn-primary btn-block"><?= esc(lang('AuthOrganizations.ssoContinue')) ?></button>
                </div>
            </form>

            <p class="text-center"><a href="<?= url_to('login') ?>"><?= esc(lang('Auth.backToLogin')) ?></a></p>
        </div>
    </div>
</div>

<?= $this->endSection() ?>
