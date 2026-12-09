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

namespace Daycry\Auth\Models;

use CodeIgniter\I18n\Time;
use Daycry\Auth\Entities\UserConsent;
use Daycry\Auth\Exceptions\DatabaseException;
use Daycry\Auth\Interfaces\ConsentRepositoryInterface;

/**
 * Default consent storage (auth_user_consents).
 *
 * Reads and anonymisation are no-ops while the table does not exist, so the
 * GDPR export and erasure keep working on installs that never enabled the
 * feature nor ran its migration.
 */
class ConsentRepository implements ConsentRepositoryInterface
{
    public function __construct(protected UserConsentModel $model)
    {
    }

    /**
     * {@inheritDoc}
     */
    public function record(int|string $userId, string $document, string $version, ?string $ipAddress, ?string $userAgent): UserConsent
    {
        $id = $this->model->insert([
            'user_id'     => $userId,
            'document'    => $document,
            'version'     => $version,
            'accepted_at' => Time::now()->toDateTimeString(),
            'ip_address'  => $ipAddress === null || $ipAddress === '' ? null : substr($ipAddress, 0, 45),
            'user_agent'  => $userAgent === null || $userAgent === '' ? null : mb_strcut($userAgent, 0, 255, 'UTF-8'),
        ], true);

        $row = is_numeric($id) ? $this->model->find($id) : null;

        if (! $row instanceof UserConsent) {
            throw new DatabaseException('Unable to record the consent.');
        }

        return $row;
    }

    /**
     * {@inheritDoc}
     */
    public function hasAccepted(int|string $userId, string $document, string $version): bool
    {
        if (! $this->tableExists()) {
            return false;
        }

        return $this->model->where('user_id', $userId)
            ->where('document', $document)
            ->where('version', $version)
            ->where('withdrawn_at')
            ->countAllResults() > 0;
    }

    /**
     * {@inheritDoc}
     */
    public function withdraw(int|string $userId, string $document): int
    {
        $active = $this->model->where('user_id', $userId)
            ->where('document', $document)
            ->where('withdrawn_at')
            ->countAllResults();

        if ($active === 0) {
            return 0;
        }

        $this->model->builder()
            ->where('user_id', $userId)
            ->where('document', $document)
            ->where('withdrawn_at')
            ->update(['withdrawn_at' => Time::now()->toDateTimeString()]);

        return $active;
    }

    /**
     * {@inheritDoc}
     */
    public function history(int|string $userId, int $limit = 0): array
    {
        if (! $this->tableExists()) {
            return [];
        }

        /** @var list<UserConsent> $rows */
        $rows = $this->model->where('user_id', $userId)
            ->orderBy('id', 'DESC')
            ->findAll(max(0, $limit));

        return $rows;
    }

    /**
     * {@inheritDoc}
     */
    public function anonymize(int|string $userId): void
    {
        if (! $this->tableExists()) {
            return;
        }

        $this->model->builder()
            ->where('user_id', $userId)
            ->update(['ip_address' => null, 'user_agent' => null]);
    }

    /**
     * Whether the consent table has been migrated.
     */
    protected function tableExists(): bool
    {
        return $this->model->tableExists();
    }
}
