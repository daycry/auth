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

namespace Daycry\Auth\Config;

use CodeIgniter\Config\BaseService;
use Daycry\Auth\Auth;
use Daycry\Auth\Authentication\Passwords;
use Daycry\Auth\Authorization\Gate;
use Daycry\Auth\Authorization\GroupPermissionRepository;
use Daycry\Auth\Config\Auth as AuthConfig;
use Daycry\Auth\Interfaces\AccessTokenRepositoryInterface;
use Daycry\Auth\Interfaces\AuditLoggerInterface;
use Daycry\Auth\Interfaces\EmailDeliveryInterface;
use Daycry\Auth\Interfaces\GroupPermissionRepositoryInterface;
use Daycry\Auth\Interfaces\JwksProviderInterface;
use Daycry\Auth\Interfaces\JwtTokenRepositoryInterface;
use Daycry\Auth\Interfaces\MfaPolicyInterface;
use Daycry\Auth\Interfaces\OAuthTokenRepositoryInterface;
use Daycry\Auth\Interfaces\OrganizationInvitationMailerInterface;
use Daycry\Auth\Interfaces\OrganizationRepositoryInterface;
use Daycry\Auth\Interfaces\PasswordChangeRecorderInterface;
use Daycry\Auth\Interfaces\ScimProvisionerInterface;
use Daycry\Auth\Interfaces\ScimTokenRepositoryInterface;
use Daycry\Auth\Interfaces\SecurityNotifierInterface;
use Daycry\Auth\Interfaces\SsoConnectionRepositoryInterface;
use Daycry\Auth\Interfaces\SsoManagerInterface;
use Daycry\Auth\Interfaces\TokenEmailSenderInterface;
use Daycry\Auth\Interfaces\UserAnonymizerInterface;
use Daycry\Auth\Interfaces\UserDataExporterInterface;
use Daycry\Auth\Interfaces\WebAuthnCredentialRepositoryInterface;
use Daycry\Auth\Interfaces\WebAuthnManagerInterface;
use Daycry\Auth\Libraries\CodeIgniterEmailDelivery;
use Daycry\Auth\Libraries\Jose\HttpJwksProvider;
use Daycry\Auth\Libraries\Logger;
use Daycry\Auth\Libraries\OrganizationInvitationMailer;
use Daycry\Auth\Libraries\SecurityNotifier;
use Daycry\Auth\Libraries\Sso\OidcClient;
use Daycry\Auth\Libraries\Sso\SamlServiceProvider;
use Daycry\Auth\Libraries\TokenEmailSender;
use Daycry\Auth\Libraries\WebAuthn\ChallengeManager;
use Daycry\Auth\Libraries\WebAuthn\WebAuthnManager;
use Daycry\Auth\Models\AccessTokenRepository;
use Daycry\Auth\Models\JwtTokenRepository;
use Daycry\Auth\Models\OAuthTokenRepository;
use Daycry\Auth\Models\OrganizationRepository;
use Daycry\Auth\Models\ScimTokenRepository;
use Daycry\Auth\Models\SsoConnectionRepository;
use Daycry\Auth\Models\UserIdentityModel;
use Daycry\Auth\Models\WebAuthnCredentialModel;
use Daycry\Auth\Models\WebAuthnCredentialRepository;
use Daycry\Auth\Services\AuditLogger;
use Daycry\Auth\Services\MfaPolicy;
use Daycry\Auth\Services\OrganizationContext;
use Daycry\Auth\Services\PasswordChangeRecorder;
use Daycry\Auth\Services\ScimProvisioner;
use Daycry\Auth\Services\SsoManager;
use Daycry\Auth\Services\UserAnonymizer;
use Daycry\Auth\Services\UserDataExporter;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\Denormalizer\WebauthnSerializerFactory;

class Services extends BaseService
{
    /**
     * Enrollment and proof policy for second factors.
     */
    public static function mfaPolicy(bool $getShared = true): MfaPolicyInterface
    {
        if ($getShared) {
            return self::getSharedInstance('mfaPolicy');
        }

        return new MfaPolicy();
    }

    /**
     * Portable account export. Replace to include application-owned profile data.
     */
    public static function userDataExporter(bool $getShared = true): UserDataExporterInterface
    {
        if ($getShared) {
            return self::getSharedInstance('userDataExporter');
        }

        return new UserDataExporter();
    }

    /**
     * Public signing keys published at a JWKS URI (OIDC providers, IdPs).
     */
    public static function jwksProvider(bool $getShared = true): JwksProviderInterface
    {
        if ($getShared) {
            return self::getSharedInstance('jwksProvider');
        }

        return new HttpJwksProvider();
    }

    /**
     * Email transport. Applications may replace it without extending this library.
     */
    public static function emailDelivery(bool $getShared = true): EmailDeliveryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('emailDelivery');
        }

        return new CodeIgniterEmailDelivery();
    }

    /**
     * The base auth class
     */
    public static function auth(bool $getShared = true): Auth
    {
        if ($getShared) {
            return self::getSharedInstance('auth');
        }

        /** @var AuthConfig $config */
        $config = config('Auth');

        return new Auth($config);
    }

    /**
     * Password utilities.
     */
    public static function passwords(bool $getShared = true): Passwords
    {
        if ($getShared) {
            return self::getSharedInstance('passwords');
        }

        /** @var AuthSecurity $config */
        $config = config('AuthSecurity');

        return new Passwords($config);
    }

    /**
     * The authorization gate. Resolves closure rules + class-based policies.
     */
    public static function gate(bool $getShared = true): Gate
    {
        if ($getShared) {
            return self::getSharedInstance('gate');
        }

        return new Gate();
    }

    /**
     * Access-token CRUD repository. Override this binding to swap token storage.
     */
    public static function accessTokenRepository(bool $getShared = true): AccessTokenRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('accessTokenRepository');
        }

        return new AccessTokenRepository(model(UserIdentityModel::class));
    }

    /**
     * JWT refresh-token CRUD repository. Override this binding to swap storage.
     */
    public static function jwtTokenRepository(bool $getShared = true): JwtTokenRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('jwtTokenRepository');
        }

        return new JwtTokenRepository(model(UserIdentityModel::class));
    }

    /**
     * First-party security notification e-mails. Override this binding to
     * customise delivery (queue, another transport, templates).
     */
    public static function securityNotifier(bool $getShared = true): SecurityNotifierInterface
    {
        if ($getShared) {
            return self::getSharedInstance('securityNotifier');
        }

        return new SecurityNotifier();
    }

    /**
     * Audit trail writer used across the library. Override this binding to
     * ship audit events elsewhere (SIEM, queue) or enrich them.
     */
    public static function auditLogger(bool $getShared = true): AuditLoggerInterface
    {
        if ($getShared) {
            return self::getSharedInstance('auditLogger');
        }

        return new AuditLogger();
    }

    /**
     * Single-use token e-mails (magic link/code, password reset, e-mail
     * change, account deletion). Override this binding to queue them or use
     * another transport.
     */
    public static function tokenEmailSender(bool $getShared = true): TokenEmailSenderInterface
    {
        if ($getShared) {
            return self::getSharedInstance('tokenEmailSender');
        }

        return new TokenEmailSender();
    }

    /**
     * Post-password-change bookkeeping (history, password_changed_at, token
     * revocation). Override this binding to add side effects.
     */
    public static function passwordChangeRecorder(bool $getShared = true): PasswordChangeRecorderInterface
    {
        if ($getShared) {
            return self::getSharedInstance('passwordChangeRecorder');
        }

        return new PasswordChangeRecorder();
    }

    /**
     * GDPR anonymisation shared by `auth:gdpr anonymize` and self-service
     * account deletion. Override this binding to scrub app-owned data too.
     */
    public static function userAnonymizer(bool $getShared = true): UserAnonymizerInterface
    {
        if ($getShared) {
            return self::getSharedInstance('userAnonymizer');
        }

        return new UserAnonymizer();
    }

    /**
     * OAuth identity CRUD repository. Override this binding to swap storage.
     */
    public static function oauthTokenRepository(bool $getShared = true): OAuthTokenRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('oauthTokenRepository');
        }

        return new OAuthTokenRepository(model(UserIdentityModel::class));
    }

    /**
     * Transactional persistence of user group/permission pivot rows. Override
     * this binding to change how RBAC assignments are stored.
     */
    public static function groupPermissionRepository(bool $getShared = true): GroupPermissionRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('groupPermissionRepository');
        }

        return new GroupPermissionRepository();
    }

    /**
     * Organizations, memberships and invitations persistence. Override this
     * binding to change how tenants are stored.
     */
    public static function organizationRepository(bool $getShared = true): OrganizationRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('organizationRepository');
        }

        return new OrganizationRepository();
    }

    /**
     * Organization invitation e-mails. Override to change the template or transport.
     */
    public static function organizationInvitationMailer(bool $getShared = true): OrganizationInvitationMailerInterface
    {
        if ($getShared) {
            return self::getSharedInstance('organizationInvitationMailer');
        }

        return new OrganizationInvitationMailer();
    }

    /**
     * The current organization of the request (header / session backed).
     */
    public static function organizationContext(bool $getShared = true): OrganizationContext
    {
        if ($getShared) {
            return self::getSharedInstance('organizationContext');
        }

        return new OrganizationContext();
    }

    /**
     * SCIM bearer tokens (hashed, organization-scoped).
     */
    public static function scimTokenRepository(bool $getShared = true): ScimTokenRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('scimTokenRepository');
        }

        return new ScimTokenRepository();
    }

    /**
     * SCIM 2.0 Users/Groups operations of one organization.
     */
    public static function scimProvisioner(bool $getShared = true): ScimProvisionerInterface
    {
        if ($getShared) {
            return self::getSharedInstance('scimProvisioner');
        }

        return new ScimProvisioner();
    }

    /**
     * Enterprise SSO connections (encrypted settings, unique domains, replay cache).
     */
    public static function ssoConnectionRepository(bool $getShared = true): SsoConnectionRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('ssoConnectionRepository');
        }

        return new SsoConnectionRepository();
    }

    /**
     * Enterprise SSO orchestration (discovery, sign-in, linking, JIT, enforcement).
     */
    public static function ssoManager(bool $getShared = true): SsoManagerInterface
    {
        if ($getShared) {
            return self::getSharedInstance('ssoManager');
        }

        return new SsoManager();
    }

    /**
     * OIDC relying-party client used by enterprise SSO connections.
     */
    public static function ssoOidcClient(bool $getShared = true): OidcClient
    {
        if ($getShared) {
            return self::getSharedInstance('ssoOidcClient');
        }

        return new OidcClient();
    }

    /**
     * SAML 2.0 service provider used by enterprise SSO connections.
     */
    public static function ssoSamlProvider(bool $getShared = true): SamlServiceProvider
    {
        if ($getShared) {
            return self::getSharedInstance('ssoSamlProvider');
        }

        return new SamlServiceProvider();
    }

    /**
     * The restful log class
     */
    public static function log(bool $getShared = true): Logger
    {
        if ($getShared) {
            return self::getSharedInstance('log');
        }

        helper('checkEndpoint');

        return new Logger(checkEndpoint());
    }

    /**
     * Symfony serializer configured for web-auth/webauthn-lib (options,
     * CredentialRecord and PublicKeyCredential (de)serialization).
     */
    public static function webAuthnSerializer(bool $getShared = true): SerializerInterface
    {
        if ($getShared) {
            return self::getSharedInstance('webAuthnSerializer');
        }

        $attestationSupport = AttestationStatementSupportManager::create();
        $attestationSupport->add(NoneAttestationStatementSupport::create());

        return (new WebauthnSerializerFactory($attestationSupport))->create();
    }

    /**
     * Validator for registration (attestation) ceremonies.
     */
    public static function webAuthnAttestationValidator(bool $getShared = true): AuthenticatorAttestationResponseValidator
    {
        if ($getShared) {
            return self::getSharedInstance('webAuthnAttestationValidator');
        }

        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins(self::webAuthnAllowedOrigins());

        return AuthenticatorAttestationResponseValidator::create($factory->creationCeremony());
    }

    /**
     * Validator for login (assertion) ceremonies.
     */
    public static function webAuthnAssertionValidator(bool $getShared = true): AuthenticatorAssertionResponseValidator
    {
        if ($getShared) {
            return self::getSharedInstance('webAuthnAssertionValidator');
        }

        $factory = new CeremonyStepManagerFactory();
        $factory->setAllowedOrigins(self::webAuthnAllowedOrigins());

        return AuthenticatorAssertionResponseValidator::create($factory->requestCeremony());
    }

    /**
     * WebAuthn credential persistence seam. Override to swap storage.
     */
    public static function webAuthnCredentialRepository(bool $getShared = true): WebAuthnCredentialRepositoryInterface
    {
        if ($getShared) {
            return self::getSharedInstance('webAuthnCredentialRepository');
        }

        return new WebAuthnCredentialRepository(
            model(WebAuthnCredentialModel::class),
            self::webAuthnSerializer(),
        );
    }

    /**
     * WebAuthn ceremony orchestrator.
     */
    public static function webAuthnManager(bool $getShared = true): WebAuthnManagerInterface
    {
        if ($getShared) {
            return self::getSharedInstance('webAuthnManager');
        }

        return new WebAuthnManager(
            self::webAuthnCredentialRepository(),
            new ChallengeManager(),
            self::webAuthnSerializer(),
            self::webAuthnAttestationValidator(),
            self::webAuthnAssertionValidator(),
        );
    }

    /**
     * Returns the list of origins accepted during a ceremony.
     *
     * @return list<string>
     */
    private static function webAuthnAllowedOrigins(): array
    {
        $origins = (array) (setting('AuthSecurity.webauthnAllowedOrigins') ?? []);
        if ($origins === []) {
            $origins = [rtrim(base_url(), '/')];
        }

        return array_values(array_map(strval(...), $origins));
    }
}
