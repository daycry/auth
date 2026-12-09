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

use CodeIgniter\Events\Events;
use CodeIgniter\HTTP\IncomingRequest;
use Daycry\Auth\Entities\UserConsent;
use Daycry\Auth\Exceptions\InvalidArgumentException;
use Daycry\Auth\Interfaces\ConsentRepositoryInterface;
use Daycry\Auth\Libraries\Consent\ConsentDocuments;
use Daycry\Auth\Services\AuditLogger;
use Throwable;

/**
 * Consent / terms tracking mixed into the User entity
 * (documents configured in `Auth::$consentDocuments`).
 */
trait HasConsents
{
    /**
     * Whether the user accepted the currently configured version of
     * $document and did not withdraw it. False for unknown documents.
     */
    public function hasAcceptedCurrent(string $document): bool
    {
        $definition = ConsentDocuments::get($document);

        if ($definition === null || $this->id === null) {
            return false;
        }

        return $this->consentRepository()->hasAccepted($this->id, $document, $definition['version']);
    }

    /**
     * Required documents whose current version the user has not accepted
     * (never accepted, outdated version or withdrawn).
     *
     * @return list<string>
     */
    public function pendingRequiredConsents(): array
    {
        return array_values(array_filter(
            ConsentDocuments::required(),
            fn (string $document): bool => ! $this->hasAcceptedCurrent($document),
        ));
    }

    /**
     * Records the acceptance of the current version of $document with the
     * request IP address and user agent. Idempotent: an active acceptance of
     * the same version is not duplicated.
     *
     * @param string|null $version The version the user was shown; it must be the configured one
     *
     * @throws InvalidArgumentException Unknown document or outdated version
     */
    public function acceptConsent(string $document, ?string $version = null): void
    {
        $definition = ConsentDocuments::get($document);

        if ($definition === null) {
            throw new InvalidArgumentException(sprintf('Unknown consent document "%s".', $document));
        }

        if ($version !== null && $version !== $definition['version']) {
            throw new InvalidArgumentException(sprintf('Version "%s" of "%s" is not the current one.', $version, $document));
        }

        if ($this->hasAcceptedCurrent($document)) {
            return;
        }

        [$ip, $userAgent] = $this->consentRequestContext();

        $this->consentRepository()->record($this->id, $document, $definition['version'], $ip, $userAgent);

        $this->consentAccepted($document, $definition['version']);
    }

    /**
     * Withdraws every active acceptance of $document. The rows are kept as
     * proof with `withdrawn_at` set.
     *
     * @return bool False when there was nothing to withdraw
     */
    public function withdrawConsent(string $document): bool
    {
        if ($this->id === null || $this->consentRepository()->withdraw($this->id, $document) === 0) {
            return false;
        }

        service('auditLogger')->record(AuditLogger::EVENT_CONSENT_WITHDRAWN, (int) $this->id, ['document' => $document]);
        Events::trigger('consent-withdrawn', $this, $document);

        return true;
    }

    /**
     * The acceptance history, newest first.
     *
     * @return list<UserConsent>
     */
    public function consents(): array
    {
        return $this->id === null ? [] : $this->consentRepository()->history($this->id);
    }

    /**
     * Emits the audit entry and `consent-accepted` event of a recorded
     * acceptance. Called after the row is stored (and committed, during
     * registration).
     */
    public function consentAccepted(string $document, string $version): void
    {
        service('auditLogger')->record(AuditLogger::EVENT_CONSENT_ACCEPTED, (int) $this->id, ['document' => $document, 'version' => $version]);
        Events::trigger('consent-accepted', $this, $document, $version);
    }

    /**
     * IP address and user agent of the current request (nulls on CLI).
     *
     * @return array{0: string|null, 1: string|null}
     */
    public function consentRequestContext(): array
    {
        try {
            $request = service('request');

            if ($request instanceof IncomingRequest) {
                $userAgent = (string) $request->getUserAgent();

                return [$request->getIPAddress(), $userAgent === '' ? null : $userAgent];
            }
        } catch (Throwable) {
            // No HTTP request (CLI): record without network context.
        }

        return [null, null];
    }

    private function consentRepository(): ConsentRepositoryInterface
    {
        return service('consentRepository');
    }
}
