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

namespace Tests\Support\Sso;

use DOMDocument;
use DOMElement;
use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;
use RuntimeException;

/**
 * A test identity provider: a self-signed certificate/key generated once per
 * process and SAML responses whose assertion is really signed (xmlseclibs, as
 * used by onelogin/php-saml), so the genuine validation code runs.
 */
final class SamlTestIdp
{
    public const ENTITY_ID = 'https://idp.example.test/metadata';
    public const SSO_URL   = 'https://idp.example.test/sso';
    public const NS_SAML   = 'urn:oasis:names:tc:SAML:2.0:assertion';
    public const NS_SAMLP  = 'urn:oasis:names:tc:SAML:2.0:protocol';

    /**
     * @var array<string, array{key: string, cert: string}>
     */
    private static array $pairs = [];

    /**
     * Key and certificate (PEM) of a named test IdP.
     *
     * @return array{key: string, cert: string}
     */
    public static function pair(string $name = 'idp'): array
    {
        if (! isset(self::$pairs[$name])) {
            $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
            if ($key === false) {
                throw new RuntimeException('openssl_pkey_new failed');
            }
            $csr  = openssl_csr_new(['commonName' => $name . '.example.test'], $key, ['digest_alg' => 'sha256']);
            $x509 = openssl_csr_sign($csr, null, $key, 30, ['digest_alg' => 'sha256']);
            openssl_x509_export($x509, $cert);
            openssl_pkey_export($key, $pem);
            self::$pairs[$name] = ['key' => $pem, 'cert' => $cert];
        }

        return self::$pairs[$name];
    }

    /**
     * The connection settings pointing at this IdP.
     *
     * @return array<string, mixed>
     */
    public static function connectionConfig(array $overrides = []): array
    {
        return $overrides + [
            'idp_entity_id'   => self::ENTITY_ID,
            'idp_sso_url'     => self::SSO_URL,
            'idp_x509cert'    => self::pair()['cert'],
            'email_attribute' => 'email',
            'role_mapping'    => ['Admins' => 'admin'],
        ];
    }

    /**
     * A base64 SAMLResponse.
     *
     * Options: `inResponseTo`, `audience`, `destination`, `recipient`,
     * `nameId`, `nameIdFormat`, `email`, `groups`, `assertionId`,
     * `notOnOrAfter` (timestamp), `notBefore`, `issuer`, `sign` (bool),
     * `signWith` (pair name).
     *
     * @param array<string, mixed> $options
     */
    public static function response(array $options): string
    {
        $now          = time();
        $assertionId  = (string) ($options['assertionId'] ?? '_a' . bin2hex(random_bytes(16)));
        $notOnOrAfter = self::time((int) ($options['notOnOrAfter'] ?? $now + 300));
        $notBefore    = self::time((int) ($options['notBefore'] ?? $now - 60));
        $instant      = self::time($now);
        $issuer       = self::xml((string) ($options['issuer'] ?? self::ENTITY_ID));
        $destination  = self::xml((string) $options['destination']);
        $recipient    = self::xml((string) ($options['recipient'] ?? $options['destination']));
        $audience     = self::xml((string) $options['audience']);
        $nameId       = self::xml((string) ($options['nameId'] ?? 'idp-subject-1'));
        $format       = self::xml((string) ($options['nameIdFormat'] ?? 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent'));
        $inResponseTo = isset($options['inResponseTo']) ? ' InResponseTo="' . self::xml((string) $options['inResponseTo']) . '"' : '';

        $attributes = '';
        if (isset($options['email'])) {
            $attributes .= self::attribute('email', [(string) $options['email']]);
        }
        if (isset($options['groups'])) {
            $attributes .= self::attribute('groups', (array) $options['groups']);
        }
        $statement = $attributes === '' ? '' : '<saml:AttributeStatement>' . $attributes . '</saml:AttributeStatement>';

        $xml = <<<XML
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r{$assertionId}" Version="2.0" IssueInstant="{$instant}" Destination="{$destination}"{$inResponseTo}>
              <saml:Issuer>{$issuer}</saml:Issuer>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
              <saml:Assertion ID="{$assertionId}" Version="2.0" IssueInstant="{$instant}">
                <saml:Issuer>{$issuer}</saml:Issuer>
                <saml:Subject>
                  <saml:NameID Format="{$format}">{$nameId}</saml:NameID>
                  <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                    <saml:SubjectConfirmationData NotOnOrAfter="{$notOnOrAfter}" Recipient="{$recipient}"{$inResponseTo}/>
                  </saml:SubjectConfirmation>
                </saml:Subject>
                <saml:Conditions NotBefore="{$notBefore}" NotOnOrAfter="{$notOnOrAfter}">
                  <saml:AudienceRestriction><saml:Audience>{$audience}</saml:Audience></saml:AudienceRestriction>
                </saml:Conditions>
                <saml:AuthnStatement AuthnInstant="{$instant}" SessionIndex="_s{$assertionId}">
                  <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
                </saml:AuthnStatement>
                {$statement}
              </saml:Assertion>
            </samlp:Response>
            XML;

        if (($options['sign'] ?? true) === true) {
            $xml = self::signAssertion($xml, self::pair((string) ($options['signWith'] ?? 'idp')));
        }

        return base64_encode($xml);
    }

    /**
     * Signs the Assertion in place (Signature right after its Issuer).
     *
     * @param array{key: string, cert: string} $pair
     */
    public static function signAssertion(string $xml, array $pair): string
    {
        $dom = new DOMDocument();
        $dom->loadXML($xml);

        $assertion = $dom->getElementsByTagNameNS(self::NS_SAML, 'Assertion')->item(0);
        if (! $assertion instanceof DOMElement) {
            throw new RuntimeException('no assertion');
        }

        $dsig = new XMLSecurityDSig();
        $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
        $dsig->addReference(
            $assertion,
            XMLSecurityDSig::SHA256,
            ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
            ['id_name' => 'ID', 'overwrite' => false],
        );

        $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
        $key->loadKey($pair['key']);
        $dsig->sign($key);
        $dsig->add509Cert($pair['cert'], true);

        $issuer = $assertion->getElementsByTagNameNS(self::NS_SAML, 'Issuer')->item(0);
        $dsig->insertSignature($assertion, $issuer?->nextSibling);

        return (string) $dom->saveXML();
    }

    /**
     * @param list<string> $values
     */
    private static function attribute(string $name, array $values): string
    {
        $out = '<saml:Attribute Name="' . self::xml($name) . '" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">';

        foreach ($values as $value) {
            $out .= '<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">' . self::xml($value) . '</saml:AttributeValue>';
        }

        return $out . '</saml:Attribute>';
    }

    private static function time(int $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $timestamp);
    }

    private static function xml(string $value): string
    {
        return htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
    }
}
