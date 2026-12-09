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

use Closure;
use CodeIgniter\Database\BaseBuilder;
use CodeIgniter\Database\BaseConnection;
use Config\Database;
use Daycry\Auth\Config\Auth;
use Daycry\Auth\Config\AuthAdmin;
use Daycry\Auth\Exceptions\ConfigurationException;

/**
 * @phpstan-type Fields  array<string, string|int|bool|list<string>>
 * @phpstan-type Request array{id: string, family: string, scope: string, operation: string, target: ?string, targetVersion: ?string, fields: Fields, author: string, createdAt: int, approver: ?string, approvedAt: ?int, completedAt: ?int, resultId: ?string}
 * @phpstan-type Result  array{id: string, secret: ?string}
 */
final class ConfigurationIntegrationStore
{
    public function __construct(private readonly BaseConnection $db, private readonly string $table)
    {
    }

    public static function connect(AuthAdmin $config): self
    {
        return new self(Database::connect($config->DBGroup ?? config(Auth::class)->DBGroup), $config->integrationRequestsTable);
    }

    public function connection(): BaseConnection
    {
        return $this->db;
    }

    /**
     * @param Fields $fields
     */
    public function draft(string $family, string $scope, string $operation, ?string $target, string $author, array $fields, ?string $targetVersion = null): string
    {
        $payload = json_encode($fields, JSON_THROW_ON_ERROR);
        if (strlen($payload) > 60000) {
            throw new ConfigurationException('The integration request is too large.', 422);
        }

        $id = bin2hex(random_bytes(16));
        if (! $this->builder()->insert([
            'id'             => $id,
            'family'         => $family,
            'scope'          => $scope,
            'operation'      => $operation,
            'target'         => $target,
            'target_version' => $targetVersion,
            'payload'        => $payload,
            'author'         => $author,
            'created_at'     => time(),
        ])) {
            throw new ConfigurationException('The integration request could not be saved.', 503);
        }

        return $id;
    }

    /**
     * @return Request
     */
    public function request(string $id): array
    {
        if (preg_match('/\A[a-f0-9]{32}\z/', $id) !== 1) {
            throw new ConfigurationException('Integration request not found.', 404);
        }
        $row = $this->builder()->where('id', $id)->get()->getRowArray();
        if ($row === null) {
            throw new ConfigurationException('Integration request not found.', 404);
        }

        return $this->hydrate($row);
    }

    /**
     * @return list<Request>
     */
    public function recent(string $family, string $scope, ?string $author): array
    {
        $query = $this->builder()->where('family', $family)->where('scope', $scope);
        if ($author !== null) {
            $query->where('author', $author);
        }

        return array_map($this->hydrate(...), $query->orderBy('created_at', 'DESC')->orderBy('id', 'DESC')->get(25)->getResultArray());
    }

    public function approve(string $id, string $actor): void
    {
        $updated = $this->builder()->where('id', $id)->where('author !=', $actor)
            ->where('approved_at')->where('completed_at')->update(['approver' => $actor, 'approved_at' => time()]);
        $this->requireSingleUpdate($updated);
    }

    /**
     * @param Request           $request
     * @param Closure(): Result $write
     *
     * @return Result
     */
    public function complete(array $request, Closure $write): array
    {
        return ConfigurationTransaction::run($this->db, function () use ($request, $write): array {
            $updated = $this->builder()->where('id', $request['id'])->where('author', $request['author'])
                ->where('approved_at', $request['approvedAt'])->where('approver', $request['approver'])
                ->where('completed_at')->update(['completed_at' => time()]);
            $this->requireSingleUpdate($updated);

            $result  = $write();
            $updated = $this->builder()->where('id', $request['id'])->update(['result_id' => $result['id']]);
            $this->requireSingleUpdate($updated);

            return $result;
        });
    }

    private function requireSingleUpdate(bool $updated): void
    {
        if (! $updated || $this->db->affectedRows() !== 1) {
            throw new ConfigurationException('The integration request has already been processed.', 409);
        }
    }

    private function builder(): BaseBuilder
    {
        return $this->db->table($this->table);
    }

    /**
     * @param array<string, mixed> $row
     *
     * @return Request
     */
    private function hydrate(array $row): array
    {
        return [
            'id'            => $row['id'],
            'family'        => $row['family'],
            'scope'         => $row['scope'],
            'operation'     => $row['operation'],
            'target'        => $row['target'],
            'targetVersion' => $row['target_version'],
            'fields'        => json_decode($row['payload'], true, flags: JSON_THROW_ON_ERROR),
            'author'        => $row['author'],
            'createdAt'     => (int) $row['created_at'],
            'approver'      => $row['approver'],
            'approvedAt'    => $row['approved_at'] === null ? null : (int) $row['approved_at'],
            'completedAt'   => $row['completed_at'] === null ? null : (int) $row['completed_at'],
            'resultId'      => $row['result_id'],
        ];
    }
}
