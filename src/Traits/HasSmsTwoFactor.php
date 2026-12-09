<?php

declare(strict_types=1);

/**
 * This file is part of Daycry Auth.
 *
 * (c) Daycry <daycry9@proton.me>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Daycry\Auth\Traits;

use Daycry\Auth\Interfaces\SmsTwoFactorInterface;

/**
 * SMS two-factor state of a user (see `service('smsTwoFactor')`).
 */
trait HasSmsTwoFactor
{
    /**
     * Whether SMS 2FA is enabled and this user has a verified phone, i.e.
     * the phone counts as an enrolled second factor.
     */
    public function hasSmsTwoFactor(): bool
    {
        /** @var SmsTwoFactorInterface $sms */
        $sms = service('smsTwoFactor');

        return $sms->isEnabled() && $sms->hasVerifiedPhone($this);
    }

    /**
     * The verified phone masked for display (`+34*******22`), or null.
     */
    public function maskedSmsPhone(): ?string
    {
        /** @var SmsTwoFactorInterface $sms */
        $sms   = service('smsTwoFactor');
        $phone = $sms->verifiedPhone($this);

        return $phone === null ? null : $sms->mask($phone);
    }
}
