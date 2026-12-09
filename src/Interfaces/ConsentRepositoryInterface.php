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

namespace Daycry\Auth\Interfaces;

use Daycry\Auth\Entities\UserConsent;

/**
 * Persistence of consent acceptances. Bound to `service('consentRepository')`.
 */
interface ConsentRepositoryInterface
{
    /**
     * Stores a new acceptance of $version of $document.
     */
    public function record(int|string $userId, string $document, string $version, ?string $ipAddress, ?string $userAgent): UserConsent;

    /**
     * Whether an active (not withdrawn) acceptance of exactly $version exists.
     */
    public function hasAccepted(int|string $userId, string $document, string $version): bool;

    /**
     * Withdraws every active acceptance of $document.
     *
     * @return int Number of acceptances withdrawn
     */
    public function withdraw(int|string $userId, string $document): int;

    /**
     * The acceptance history of a user, newest first.
     *
     * @param int $limit 0 = no limit
     *
     * @return list<UserConsent>
     */
    public function history(int|string $userId, int $limit = 0): array;

    /**
     * Strips the network data (IP address, user agent) from every row of a
     * user while keeping the rows themselves as proof.
     */
    public function anonymize(int|string $userId): void;
}
