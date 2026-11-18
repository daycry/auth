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

namespace Daycry\Auth\Libraries\Consent;

/**
 * Reads and normalises `Auth::$consentDocuments`.
 *
 * Invalid entries (bad identifier, missing or oversized version) are skipped
 * so a typo never makes a document silently "accepted".
 */
class ConsentDocuments
{
    /**
     * Document identifiers: letters, digits, `_` and `-`, at most 64 characters.
     */
    public const ID_PATTERN = '/\A[A-Za-z0-9_-]{1,64}\z/';

    /**
     * The configured documents.
     *
     * @return array<string, array{version: string, required: bool, url: string|null, label: string}>
     */
    public static function all(): array
    {
        $raw = setting('Auth.consentDocuments');
        if (! is_array($raw)) {
            return [];
        }

        $documents = [];

        foreach ($raw as $id => $definition) {
            if (! is_string($id) || preg_match(self::ID_PATTERN, $id) !== 1 || ! is_array($definition)) {
                continue;
            }

            $version = $definition['version'] ?? null;
            if (! is_scalar($version) || trim((string) $version) === '' || strlen(trim((string) $version)) > 64) {
                continue;
            }

            $url   = $definition['url'] ?? null;
            $label = $definition['label'] ?? null;

            $documents[$id] = [
                'version'  => trim((string) $version),
                'required' => ($definition['required'] ?? false) === true,
                'url'      => is_string($url) && $url !== '' ? $url : null,
                'label'    => is_string($label) && $label !== '' ? $label : $id,
            ];
        }

        return $documents;
    }

    /**
     * Whether at least one document is configured (the feature is on).
     */
    public static function enabled(): bool
    {
        return self::all() !== [];
    }

    /**
     * @return array{version: string, required: bool, url: string|null, label: string}|null
     */
    public static function get(string $document): ?array
    {
        return self::all()[$document] ?? null;
    }

    /**
     * Identifiers of the required documents.
     *
     * @return list<string>
     */
    public static function required(): array
    {
        return array_keys(array_filter(self::all(), static fn (array $doc): bool => $doc['required']));
    }

    /**
     * Configured documents ticked in a `consent[<document>]` submission.
     * Unknown identifiers are ignored. Accepted values: true, 1, "1", "on",
     * "yes", "true".
     *
     * @return list<string>
     */
    public static function ticked(mixed $submission): array
    {
        if (! is_array($submission)) {
            return [];
        }

        $ticked = [];

        foreach (array_keys(self::all()) as $document) {
            $value = $submission[$document] ?? null;

            if ($value === true || (is_scalar($value) && filter_var($value, FILTER_VALIDATE_BOOLEAN))) {
                $ticked[] = $document;
            }
        }

        return $ticked;
    }

    /**
     * Required documents missing from a submission.
     *
     * @return list<string>
     */
    public static function missingRequired(mixed $submission): array
    {
        return array_values(array_diff(self::required(), self::ticked($submission)));
    }
}
