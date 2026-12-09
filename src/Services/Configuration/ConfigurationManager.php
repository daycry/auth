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

namespace Daycry\Auth\Services\Configuration;

use Daycry\Auth\Exceptions\ConfigurationException;
use Daycry\Auth\Models\ConfigurationRevisionStore;

/**
 * @phpstan-import-type Values from ConfigurationRevisionStore
 * @phpstan-import-type Revision from ConfigurationRevisionStore
 */
final class ConfigurationManager
{
    public function __construct(
        private readonly ConfigurationCatalog $catalog,
        private readonly ConfigurationAccess $access,
        private readonly ConfigurationRevisionStore $store,
    ) {
    }

    /**
     * @return array{generation: int, id: ?string, values: Values}
     */
    public function active(string $actor): array
    {
        $this->access->authorize($actor, ConfigurationAccess::VIEW);

        return $this->store->active();
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function history(string $actor): array
    {
        $this->access->authorize($actor, ConfigurationAccess::VIEW);

        return $this->store->history();
    }

    /**
     * @param array<string, mixed> $changes
     * @param list<mixed>          $inherit
     */
    public function draft(string $actor, int $base, array $changes, array $inherit): string
    {
        $this->access->authorize($actor, ConfigurationAccess::VIEW);
        $this->access->authorize($actor, ConfigurationAccess::EDIT);
        $this->requireRuntime();
        $active = $this->store->active();

        if ($base !== $active['generation']) {
            throw new ConfigurationException('The active revision has changed.', 409);
        }

        $values = $active['values'];

        foreach ($changes as $key => $value) {
            if ($value !== '') {
                $values[$key] = $this->catalog->normalize($key, $value);
            }
        }

        foreach ($inherit as $key) {
            if (! is_string($key) || ! $this->catalog->editable($key)) {
                throw new ConfigurationException('An invalid inherited setting was selected.', 422);
            }
            unset($values[$key]);
        }
        ksort($values);
        if ($values === $active['values']) {
            throw new ConfigurationException('The draft contains no changes.', 422);
        }
        $this->validateValues($values);

        return $this->store->createDraft($actor, $base, $values);
    }

    /**
     * @return Revision
     */
    public function review(string $id, string $actor): array
    {
        $this->access->authorize($actor, ConfigurationAccess::VIEW);
        $revision = $this->store->revision($id);
        if ($revision['generation'] === null && $revision['author'] !== $actor && ! $this->access->allows($actor, ConfigurationAccess::APPROVE)) {
            throw new ConfigurationException('Configuration revision not found.', 404);
        }

        return $revision;
    }

    public function approve(string $id, string $actor): void
    {
        $this->access->authorize($actor, ConfigurationAccess::APPROVE);
        $this->requireRuntime();
        $draft = $this->review($id, $actor);
        $this->validateValues($draft['values']);
        $this->store->approve($id, $actor);
    }

    public function publish(string $id, string $actor): void
    {
        $this->access->authorize($actor, ConfigurationAccess::PUBLISH);
        $this->requireRuntime();
        $draft  = $this->review($id, $actor);
        $active = $this->store->active();
        if ($draft['author'] !== $actor) {
            throw new ConfigurationException('Only the draft author may publish it.', 403);
        }
        if ($draft['generation'] !== null || $draft['base'] !== $active['generation']) {
            throw new ConfigurationException('The active revision has changed.', 409);
        }
        $this->validateValues($draft['values']);

        if ($this->requiresApproval($active['values'], $draft['values'])
            && ! $this->access->hasCurrentApproval($draft['approver'], $draft['approvedAt'])) {
            throw new ConfigurationException('A current approval from a second authorized operator is required.', 409);
        }

        $this->store->publish($id, $actor, $draft['base']);
    }

    /**
     * Creates a new draft based on a published revision. Recovery through
     * the web uses the same approval rules as any other publication.
     */
    public function draftRestore(string $id, string $actor): string
    {
        $this->access->authorize($actor, ConfigurationAccess::EDIT);
        $this->requireRuntime();
        $revision = $this->review($id, $actor);
        if ($revision['generation'] === null) {
            throw new ConfigurationException('Only published revisions can be restored.', 422);
        }
        $this->validateValues($revision['values']);

        return $this->store->createDraft($actor, $this->store->active()['generation'], $revision['values']);
    }

    /**
     * @param Values $before
     * @param Values $after
     */
    public function requiresApproval(array $before, array $after): bool
    {
        foreach (array_keys($before + $after) as $key) {
            if (($before[$key] ?? null) !== ($after[$key] ?? null) && $this->catalog->critical($key)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param Values $values
     */
    public function validateValues(array $values): void
    {
        foreach ($values as $key => $value) {
            $this->catalog->normalize($key, $value);
        }
    }

    private function requireRuntime(): void
    {
        if (! ConfigurationSettingsHandler::installed()) {
            throw new ConfigurationException('Install the read-only configuration Settings handler before editing.', 503);
        }
    }
}
