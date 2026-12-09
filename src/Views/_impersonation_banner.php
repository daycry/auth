<?php
/**
 * Impersonation banner (`impersonation_banner` view key), rendered by the
 * impersonation_banner() helper while an administrator impersonates a user.
 *
 * @var \Daycry\Auth\Entities\User      $user         The impersonated user
 * @var \Daycry\Auth\Entities\User|null $impersonator The administrator
 * @var string                          $stopUrl      POST target that ends the impersonation
 * @var int|null                        $expiresAt    Unix time of the automatic end
 */
$userName         = (string) ($user->username ?? $user->email ?? $user->id);
$impersonatorName = $impersonator === null ? '?' : (string) ($impersonator->username ?? $impersonator->email ?? $impersonator->id);
?>
<div class="alert alert-warning d-flex flex-wrap align-items-center justify-content-between gap-2 mb-0 rounded-0 auth-impersonation-banner" role="alert">
    <span>
        <?= lang('AuthCompliance.impersonationBanner', [esc($userName), esc($impersonatorName)]) ?>
        <?php if ($expiresAt !== null) : ?>
            <small class="text-muted">(<?= esc(date('H:i', $expiresAt)) ?>)</small>
        <?php endif ?>
    </span>
    <form action="<?= esc($stopUrl) ?>" method="post" class="m-0">
        <?= csrf_field() ?>
        <button type="submit" class="btn btn-sm btn-dark"><?= lang('AuthCompliance.impersonationStop') ?></button>
    </form>
</div>
