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

namespace Daycry\Auth\Services;

/**
 * Result of {@see AuditHashChain::verify()}.
 */
final class AuditChainVerification
{
    /**
     * Chained rows whose link and content were verified.
     */
    public int $checked = 0;

    /**
     * Rows before the chain started (no hashes at all), skipped.
     */
    public int $legacy = 0;

    /**
     * Id of the first verified row.
     */
    public ?int $firstId = null;

    /**
     * Id of the last verified row.
     */
    public ?int $lastId = null;

    /**
     * `prev_hash` of the first verified row: null for the genesis row,
     * otherwise the anchor left by retention (or by --from).
     */
    public ?string $anchor = null;

    /**
     * Id of the first broken link, null when the chain is intact.
     */
    public ?int $brokenId = null;

    /**
     * Human-readable reason for the failure.
     */
    public ?string $reason = null;

    /**
     * Whether the chain verified.
     */
    public function isIntact(): bool
    {
        return $this->brokenId === null;
    }

    /**
     * Marks the verification as failed at $id.
     */
    public function fail(int $id, string $reason): self
    {
        $this->brokenId = $id;
        $this->reason   = $reason;

        return $this;
    }
}
