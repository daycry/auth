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

use CodeIgniter\Database\BaseConnection;
use Config\Database;
use Daycry\Auth\Config\Auth;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Exceptions\ConfigurationException;

/**
 * @phpstan-type Values   array<string, bool|int|string>
 * @phpstan-type Revision array{id: string, base: int, generation: ?int, author: string, approver: ?string, approvedAt: ?int, values: Values, createdAt: string}
 */
class ConfigurationRevisionStore
{
    /**
     * @param array{state: string, revisions: string, events: string} $tables
     */
    public function __construct(private readonly BaseConnection $db, private readonly array $tables)
    {
    }

    public static function connect(AuthAdmin $config): self
    {
        return new self(Database::connect($config->DBGroup ?? config(Auth::class)->DBGroup), $config->tables);
    }

    /**
     * @return array{generation: int, id: ?string, values: Values}
     */
    public function active(): array
    {
        $state = $this->db->table($this->tables['state'])->where('id', 1)->get()->getRowArray();
        if ($state === null) {
            throw new ConfigurationException('Configuration storage is not initialized.', 503);
        }

        $id = $state['revision_id'];

        return [
            'generation' => (int) $state['generation'],
            'id'         => $id,
            'values'     => $id === null ? [] : $this->revision($id)['values'],
        ];
    }

    /**
     * @return Revision
     */
    public function revision(string $id): array
    {
        $row = $this->db->table($this->tables['revisions'])->where('id', $id)->get()->getRowArray();
        if ($row === null) {
            throw new ConfigurationException('Configuration revision not found.', 404);
        }

        return [
            'id'         => $row['id'],
            'base'       => (int) $row['base_generation'],
            'generation' => $row['applied_generation'] === null ? null : (int) $row['applied_generation'],
            'author'     => $row['author'],
            'approver'   => $row['approver'],
            'approvedAt' => $row['approved_at'] === null ? null : (int) $row['approved_at'],
            'values'     => json_decode($row['payload'], true, flags: JSON_THROW_ON_ERROR),
            'createdAt'  => $row['created_at'],
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function history(): array
    {
        return $this->db->table($this->tables['events'])
            ->select('revision_id, actor, operation, created_at')
            ->orderBy('id', 'DESC')
            ->get(50)
            ->getResultArray();
    }

    /**
     * @param Values $values
     */
    public function createDraft(string $actor, int $base, array $values): string
    {
        $id = bin2hex(random_bytes(16));
        ConfigurationTransaction::run($this->db, function () use ($id, $actor, $base, $values): void {
            $this->insertRevision($id, $actor, $base, $values);
            $this->audit($id, $actor, 'draft');
        });

        return $id;
    }

    public function approve(string $id, string $actor): void
    {
        ConfigurationTransaction::run($this->db, function () use ($id, $actor): void {
            $draft = $this->revision($id);
            if ($draft['author'] === $actor || $draft['base'] !== $this->active()['generation']) {
                throw new ConfigurationException('This draft cannot be approved.', 409);
            }

            $updated = $this->db->table($this->tables['revisions'])
                ->where('id', $id)->where('approver')->where('applied_generation')
                ->update(['approver' => $actor, 'approved_at' => time()]);
            $this->requireSingleUpdate($updated, 'This draft has already been processed.');
            $this->audit($id, $actor, 'approve');
        });
    }

    public function publish(string $id, string $actor, int $base): void
    {
        ConfigurationTransaction::run($this->db, function () use ($id, $actor, $base): void {
            $this->activate($id, $actor, $base, 'publish');
        });
    }

    /**
     * @param Values $values
     */
    public function restore(string $actor, int $base, array $values): string
    {
        $id = bin2hex(random_bytes(16));
        ConfigurationTransaction::run($this->db, function () use ($id, $actor, $base, $values): void {
            $this->insertRevision($id, $actor, $base, $values);
            $this->activate($id, $actor, $base, 'restore');
        });

        return $id;
    }

    /**
     * @param Values $values
     */
    private function insertRevision(string $id, string $actor, int $base, array $values): void
    {
        $inserted = $this->db->table($this->tables['revisions'])->insert([
            'id'              => $id,
            'base_generation' => $base,
            'author'          => $actor,
            'payload'         => json_encode($values, JSON_THROW_ON_ERROR),
            'created_at'      => gmdate('Y-m-d H:i:s'),
        ]);
        if (! $inserted) {
            throw new ConfigurationException('The configuration revision could not be saved.', 503);
        }
    }

    private function activate(string $id, string $actor, int $base, string $operation): void
    {
        $updated = $this->db->table($this->tables['state'])->where('id', 1)->where('generation', $base)
            ->update(['generation' => $base + 1, 'revision_id' => $id]);
        $this->requireSingleUpdate($updated, 'The active revision has changed.');

        $updated = $this->db->table($this->tables['revisions'])
            ->where('id', $id)->where('author', $actor)->where('base_generation', $base)->where('applied_generation')
            ->update(['applied_generation' => $base + 1]);
        $this->requireSingleUpdate($updated, 'This draft has already been processed.');
        $this->audit($id, $actor, $operation);
    }

    private function requireSingleUpdate(bool $updated, string $message): void
    {
        if (! $updated || $this->db->affectedRows() !== 1) {
            throw new ConfigurationException($message, 409);
        }
    }

    private function audit(string $id, string $actor, string $operation): void
    {
        if (! $this->db->table($this->tables['events'])->insert([
            'revision_id' => $id,
            'actor'       => $actor,
            'operation'   => $operation,
            'created_at'  => gmdate('Y-m-d H:i:s'),
        ])) {
            throw new ConfigurationException('The configuration event could not be recorded.', 503);
        }
    }
}
