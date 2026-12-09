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

namespace Daycry\Auth\Libraries\Sso;

use Daycry\Auth\Entities\SsoConnection;
use Daycry\Auth\Exceptions\SsoException;
use OneLogin\Saml2\Auth as SamlAuth;
use OneLogin\Saml2\Constants;
use OneLogin\Saml2\Utils as SamlUtils;
use Throwable;

/**
 * SAML 2.0 service provider for one connection, built on onelogin/php-saml
 * (optional dependency: `composer require onelogin/php-saml:^4`).
 *
 * Always strict: signed assertions are mandatory, the XML is schema
 * validated, audience / destination / recipient / time conditions are
 * enforced, deprecated algorithms are rejected and the response must answer
 * the AuthnRequest stored for the browser session (`InResponseTo`). The
 * current URL used for the destination and recipient checks is the
 * canonical ACS URL of the connection, never one derived from Host headers.
 */
class SamlServiceProvider
{
    /**
     * Whether onelogin/php-saml is installed.
     */
    public static function available(): bool
    {
        return class_exists(SamlAuth::class);
    }

    /**
     * Builds the AuthnRequest redirect.
     *
     * @param array<string, mixed> $config
     *
     * @return array{url: string, requestId: string}
     *
     * @throws SsoException
     */
    public function login(SsoConnection $connection, array $config, string $acsUrl, string $metadataUrl, ?string $relayState): array
    {
        try {
            $auth = $this->auth($connection, $config, $acsUrl, $metadataUrl);
            $url  = $auth->login($relayState ?? '/', [], false, false, true);
        } catch (Throwable $e) {
            throw SsoException::failed('SAML AuthnRequest could not be built', $e);
        }

        return ['url' => (string) $url, 'requestId' => (string) $auth->getLastRequestID()];
    }

    /**
     * Validates the posted SAMLResponse.
     *
     * @param array<string, mixed> $config
     * @param string|null          $requestId The stored AuthnRequest id (null = IdP-initiated).
     *
     * @return array{nameId: string, nameIdFormat: string|null, attributes: array<string, list<string>>, assertionId: string, notOnOrAfter: int}
     *
     * @throws SsoException
     */
    public function process(SsoConnection $connection, array $config, string $acsUrl, string $metadataUrl, ?string $requestId): array
    {
        $server   = service('superglobals');
        $previous = ['REQUEST_URI' => $server->server('REQUEST_URI'), 'QUERY_STRING' => $server->server('QUERY_STRING')];

        try {
            $auth = $this->auth($connection, $config, $acsUrl, $metadataUrl);
            $this->pinCurrentUrl($acsUrl);
            $auth->processResponse($requestId);
        } catch (Throwable $e) {
            throw SsoException::failed('SAML response could not be processed', $e);
        } finally {
            SamlUtils::setBaseURL('');

            foreach ($previous as $key => $value) {
                if ($value === null) {
                    $server->unsetServer($key);
                } else {
                    $server->setServer($key, $value);
                }
            }
        }

        if ($auth->getErrors() !== [] || ! $auth->isAuthenticated()) {
            $reason = (string) $auth->getLastErrorReason();

            throw SsoException::failed('SAML response rejected: ' . ($reason !== '' ? $reason : implode(',', $auth->getErrors())));
        }

        $nameId      = (string) $auth->getNameId();
        $assertionId = (string) $auth->getLastAssertionId();
        if ($nameId === '' || strlen($nameId) > 255 || $assertionId === '') {
            throw SsoException::failed('SAML response has no usable NameID or assertion id');
        }

        $attributes = [];

        foreach ((array) $auth->getAttributes() as $name => $values) {
            $attributes[(string) $name] = array_values(array_map(strval(...), (array) $values));
        }

        return [
            'nameId'       => $nameId,
            'nameIdFormat' => $auth->getNameIdFormat(),
            'attributes'   => $attributes,
            'assertionId'  => $assertionId,
            'notOnOrAfter' => (int) ($auth->getLastAssertionNotOnOrAfter() ?? (time() + 300)),
        ];
    }

    /**
     * The SP metadata XML of the connection.
     *
     * @param array<string, mixed> $config
     *
     * @throws SsoException
     */
    public function metadata(SsoConnection $connection, array $config, string $acsUrl, string $metadataUrl): string
    {
        try {
            $settings = $this->auth($connection, $config, $acsUrl, $metadataUrl)->getSettings();
            $xml      = $settings->getSPMetadata();
            if ($settings->validateMetadata($xml) !== []) {
                throw SsoException::failed('invalid SP metadata');
            }
        } catch (SsoException $e) {
            throw $e;
        } catch (Throwable $e) {
            throw SsoException::failed('SP metadata could not be built', $e);
        }

        return $xml;
    }

    /**
     * onelogin settings: strict, signed assertions required.
     *
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    public function settings(SsoConnection $connection, array $config, string $acsUrl, string $metadataUrl): array
    {
        $certs   = array_values((array) ($config['idp_x509cert_multi'] ?? []));
        $signing = isset($config['sp_x509cert'], $config['sp_private_key']);

        return [
            'strict' => true,
            'debug'  => false,
            'sp'     => [
                'entityId'                 => (string) ($config['sp_entity_id'] ?? $metadataUrl),
                'assertionConsumerService' => ['url' => $acsUrl, 'binding' => Constants::BINDING_HTTP_POST],
                'NameIDFormat'             => (string) ($config['name_id_format'] ?? Constants::NAMEID_PERSISTENT),
                'x509cert'                 => $signing ? (string) $config['sp_x509cert'] : '',
                'privateKey'               => $signing ? (string) $config['sp_private_key'] : '',
            ],
            'idp' => [
                'entityId'            => (string) $config['idp_entity_id'],
                'singleSignOnService' => ['url' => (string) $config['idp_sso_url'], 'binding' => Constants::BINDING_HTTP_REDIRECT],
                'x509cert'            => $certs[0] ?? '',
                'x509certMulti'       => ['signing' => $certs],
            ],
            'security' => [
                'authnRequestsSigned'                        => $signing,
                'wantAssertionsSigned'                       => true,
                'wantMessagesSigned'                         => false,
                'wantNameId'                                 => true,
                'wantXMLValidation'                          => true,
                'requestedAuthnContext'                      => false,
                'rejectUnsolicitedResponsesWithInResponseTo' => true,
                'destinationStrictlyMatches'                 => true,
                'relaxDestinationValidation'                 => false,
                'requireDestination'                         => true,
                'rejectDeprecatedAlgorithm'                  => true,
                'signatureAlgorithm'                         => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
                'digestAlgorithm'                            => 'http://www.w3.org/2001/04/xmlenc#sha256',
            ],
        ];
    }

    /**
     * @param array<string, mixed> $config
     */
    protected function auth(SsoConnection $connection, array $config, string $acsUrl, string $metadataUrl): SamlAuth
    {
        if (! self::available()) {
            throw SsoException::samlUnavailable();
        }

        return new SamlAuth($this->settings($connection, $config, $acsUrl, $metadataUrl));
    }

    /**
     * Makes onelogin compare Destination / Recipient with the canonical ACS URL.
     */
    protected function pinCurrentUrl(string $acsUrl): void
    {
        $parts  = parse_url($acsUrl);
        $scheme = strtolower((string) ($parts['scheme'] ?? 'https'));
        $host   = (string) ($parts['host'] ?? '');
        $port   = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);

        SamlUtils::setBaseURL('');
        SamlUtils::setSelfProtocol($scheme);
        SamlUtils::setSelfHost($host);
        SamlUtils::setSelfPort($port);
        service('superglobals')->setServer('REQUEST_URI', (string) ($parts['path'] ?? '/'))->unsetServer('QUERY_STRING');
    }
}
