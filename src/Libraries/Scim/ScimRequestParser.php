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

namespace Daycry\Auth\Libraries\Scim;

use Daycry\Auth\Exceptions\ScimException;

/**
 * Parses request shapes shared by SCIM Users and Groups.
 */
final class ScimRequestParser
{
    public const SCHEMA_USER  = 'urn:ietf:params:scim:schemas:core:2.0:User';
    public const SCHEMA_PATCH = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';

    /**
     * @return array{0: int, 1: int}
     */
    public static function paging(int $startIndex, int $count, int $maxResults): array
    {
        return [max(1, $startIndex), max(0, min(max(1, $maxResults), $count))];
    }

    /**
     * Parses `<attribute> eq "<value>"`.
     *
     * @param list<string> $allowed Lowercased attribute names.
     *
     * @return array{0: string, 1: string}
     */
    public static function parseFilter(string $filter, array $allowed): array
    {
        if (strlen($filter) > 512 || preg_match('/^\s*([a-zA-Z.:0-9]+)\s+eq\s+"((?:[^"\\\\]|\\\\.)*)"\s*$/i', $filter, $match) !== 1) {
            throw ScimException::invalidFilter();
        }

        $attribute = strtolower($match[1]);
        if (str_starts_with($attribute, strtolower(self::SCHEMA_USER) . ':')) {
            $attribute = substr($attribute, strlen(self::SCHEMA_USER) + 1);
        }
        if (! in_array($attribute, $allowed, true)) {
            throw ScimException::invalidFilter();
        }

        $value = json_decode('"' . $match[2] . '"');
        if (! is_string($value)) {
            throw ScimException::invalidFilter();
        }

        return [$attribute, $value];
    }

    /**
     * Normalised PatchOp operations: list of [op, path|null, value].
     *
     * @param array<string, mixed> $body
     *
     * @return list<array{0: string, 1: string|null, 2: mixed}>
     */
    public static function operations(array $body, int $maxOperations): array
    {
        $schemas = $body['schemas'] ?? [self::SCHEMA_PATCH];
        if (! is_array($schemas) || ! in_array(self::SCHEMA_PATCH, $schemas, true)) {
            throw ScimException::invalidSyntax('The PatchOp schema is required.');
        }

        $operations = $body['Operations'] ?? $body['operations'] ?? null;
        if (! is_array($operations) || $operations === [] || ! array_is_list($operations) || count($operations) > $maxOperations) {
            throw ScimException::invalidSyntax('Operations must be a non-empty list.');
        }

        $out = [];

        foreach ($operations as $operation) {
            if (! is_array($operation)) {
                throw ScimException::invalidSyntax();
            }
            $operation = array_change_key_case($operation, CASE_LOWER);
            $op        = is_string($operation['op'] ?? null) ? strtolower($operation['op']) : '';
            if (! in_array($op, ['add', 'replace', 'remove'], true)) {
                throw ScimException::invalidSyntax('Unsupported operation.');
            }
            $path = $operation['path'] ?? null;
            if ($path !== null && (! is_string($path) || $path === '' || strlen($path) > 256)) {
                throw ScimException::invalidPath();
            }
            if ($op !== 'remove' && ! array_key_exists('value', $operation)) {
                throw ScimException::invalidSyntax('The operation needs a value.');
            }
            $out[] = [$op, $path, $operation['value'] ?? null];
        }

        return $out;
    }

    /**
     * @param array<string, mixed> $body
     */
    public static function assertSchema(array $body, string $schema): void
    {
        if (array_key_exists('schemas', $body) && (! is_array($body['schemas']) || ! in_array($schema, $body['schemas'], true))) {
            throw ScimException::invalidSyntax('The ' . $schema . ' schema is required.');
        }
    }

    /**
     * @return list<string>
     */
    public static function memberIds(mixed $value, int $maxMembers): array
    {
        if (! is_array($value) || ! array_is_list($value) || count($value) > $maxMembers) {
            throw ScimException::invalidValue('members must be a list.');
        }

        $ids = [];

        foreach ($value as $member) {
            if (! is_array($member) || ! is_string($member['value'] ?? null)) {
                throw ScimException::invalidValue('members entries need a value.');
            }
            $ids[] = $member['value'];
        }

        return $ids;
    }
}
