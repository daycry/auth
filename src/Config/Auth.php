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

use CodeIgniter\Config\BaseConfig;
use Daycry\Auth\Authentication\Actions\Email2FA;
use Daycry\Auth\Authentication\Actions\EmailActivator;
use Daycry\Auth\Authentication\Actions\Totp2FA;
use Daycry\Auth\Authentication\Actions\Webauthn2FA;
use Daycry\Auth\Authentication\Authenticators\AccessToken;
use Daycry\Auth\Authentication\Authenticators\HmacSha256;
use Daycry\Auth\Authentication\Authenticators\JWT;
use Daycry\Auth\Authentication\Authenticators\Session;
use Daycry\Auth\Authentication\JWT\Adapters\DaycryJWTAdapter;
use Daycry\Auth\Interfaces\ActionInterface;
use Daycry\Auth\Interfaces\AuthenticatorInterface;
use Daycry\Auth\Models\UserModel;

class Auth extends BaseConfig
{
    /** DATABASE */

    /**
     * --------------------------------------------------------------------
     * Customize the DB group used for each model
     * --------------------------------------------------------------------
     */
    public ?string $DBGroup = null;

    /**
     * --------------------------------------------------------------------
     * Customize Name of Shield Tables
     * --------------------------------------------------------------------
     * Only change if you want to rename the default Shield table names
     *
     * It may be necessary to change the names of the tables for
     * security reasons, to prevent the conflict of table names,
     * the internal policy of the companies or any other reason.
     *
     * - users                  Auth Users Table, the users info is stored.
     * - auth_identities        Auth Identities Table, Used for storage of passwords, access tokens, social login identities, etc.
     * - auth_logins            Auth Login Attempts, Table records login attempts.
     * - auth_token_logins      Auth Token Login Attempts Table, Records Bearer Token type login attempts.
     * - auth_remember_tokens   Auth Remember Tokens (remember-me) Table.
     * - auth_groups_users      Groups Users Table.
     * - auth_permissions_users Users Permissions Table.
     *
     * @var array<string, string>
     */
    public array $tables = [
        'users'                => 'users',
        'permissions'          => 'auth_permissions',
        'permissions_users'    => 'auth_permissions_users',
        'identities'           => 'auth_users_identities',
        'logins'               => 'auth_logins',
        'remember_tokens'      => 'auth_remember_tokens',
        'groups'               => 'auth_groups',
        'permissions_groups'   => 'auth_permissions_groups',
        'groups_users'         => 'auth_groups_users',
        'logs'                 => 'auth_logs',
        'apis'                 => 'auth_apis',
        'controllers'          => 'auth_controllers',
        'endpoints'            => 'auth_endpoints',
        'attempts'             => 'auth_attempts',
        'rates'                => 'auth_rates',
        'device_sessions'      => 'auth_device_sessions',
        'audit_logs'           => 'auth_audit_logs',
        'totp_backup_codes'    => 'auth_totp_backup_codes',
        'password_history'     => 'auth_password_history',
        'webauthn_credentials' => 'auth_webauthn_credentials',
        'user_consents'        => 'auth_user_consents',
        // Integrations: audit hash-chain head, OIDC RP sessions, webhook deliveries.
        'audit_chain'        => 'auth_audit_chain',
        'oidc_sessions'      => 'auth_oidc_sessions',
        'webhook_deliveries' => 'auth_webhook_deliveries',
        // Organizations, enterprise SSO and SCIM (Config\AuthOrganizations)
        'organizations'            => 'auth_organizations',
        'organization_users'       => 'auth_organization_users',
        'organization_invitations' => 'auth_organization_invitations',
        'sso_connections'          => 'auth_sso_connections',
        'sso_domains'              => 'auth_sso_domains',
        'sso_replay'               => 'auth_sso_replay',
        'scim_tokens'              => 'auth_scim_tokens',
        // OpenID Connect provider (AuthIdentityProvider)
        'oidc_clients'             => 'auth_oidc_clients',
        'oidc_authorization_codes' => 'auth_oidc_authorization_codes',
        'oidc_refresh_tokens'      => 'auth_oidc_refresh_tokens',
        'oidc_consents'            => 'auth_oidc_consents',
    ];

    /** AUTHENTICATION CONFIGURATION */

    /**
     * --------------------------------------------------------------------
     * Authenticators
     * --------------------------------------------------------------------
     * The available authentication systems, listed
     * with alias and class name. These can be referenced
     * by alias in the auth helper:
     *      auth('tokens')->attempt($credentials);
     *
     * @var array<string, class-string<AuthenticatorInterface>>
     */
    public array $authenticators = [
        'access_token' => AccessToken::class,
        'session'      => Session::class,
        'jwt'          => JWT::class,
        'hmac'         => HmacSha256::class, // HMAC-SHA256 request signing (opt-in: add to a filter/chain)
    ];

    /**
     * --------------------------------------------------------------------
     * Default Authenticator
     * --------------------------------------------------------------------
     * The Authenticator to use when none is specified.
     * Uses the $key from the $authenticators array above.
     */
    public string $defaultAuthenticator = 'session';

    /**
     * --------------------------------------------------------------------
     * Authentication Chain
     * --------------------------------------------------------------------
     * The Authenticators to test logged in status against
     * when using the 'chain' filter. Each Authenticator listed will be checked.
     * If no match is found, then the next in the chain will be checked.
     *
     * @var         list<string>
     * @phpstan-var list<string>
     */
    public array $authenticationChain = [
        'session',
        'access_token',
        'jwt',
    ];

    public string $jwtAdapter = DaycryJWTAdapter::class;

    /**
     * --------------------------------------------------------------------
     * Name of Authenticator Header
     * --------------------------------------------------------------------
     * The name of Header that the Authorization token should be found.
     * According to the specs, this should be `Authorization`, but rare
     * circumstances might need a different header.
     */
    public array $authenticatorHeader = [
        'access_token' => 'X-API-KEY',
        'jwt'          => 'Authorization',
        'hmac'         => 'Authorization',
    ];

    /**
     * --------------------------------------------------------------------
     * Session Authenticator Configuration
     * --------------------------------------------------------------------
     * These settings only apply if you are using the Session Authenticator
     * for authentication.
     *
     * - field                  The name of the key the current user info is stored in session
     * - allowRemembering       Does the system allow use of "remember-me"
     * - rememberCookieName     The name of the cookie to use for "remember-me"
     * - rememberLength         The length of time, in seconds, to remember a user.
     *
     * @var array<string, bool|int|string>
     */
    public array $sessionConfig = [
        'field'               => 'user',
        'allowRemembering'    => true,
        'rememberCookieName'  => 'remember',
        'rememberLength'      => 30 * DAY,
        'trackDeviceSessions' => true,
        'idleTimeout'         => 0,
        'absoluteTimeout'     => 0,
    ];

    /**
     * --------------------------------------------------------------------
     * Maximum Concurrent Sessions Per User
     * --------------------------------------------------------------------
     * When > 0, the oldest active device sessions are terminated on each
     * new login so that no user has more than this many active sessions.
     *
     * Requires `sessionConfig.trackDeviceSessions = true`.
     * 0 = no limit (default).
     */
    public int $maxConcurrentSessions = 0;

    /**
     * --------------------------------------------------------------------
     * HTTP Basic Auth Realm
     * --------------------------------------------------------------------
     * Realm string sent in the `WWW-Authenticate: Basic realm="..."` header
     * when the `basic-auth` filter rejects a request. Browsers display this
     * value to the user; clients use it as a credential-cache key.
     */
    public string $basicAuthRealm = 'Restricted';

    /**
     * --------------------------------------------------------------------
     * Gates & Policies
     * --------------------------------------------------------------------
     * When `gateAutoDiscover` is true, the Gate resolves a missing
     * ability by looking up `{policyNamespace}{ResourceShortName}Policy`
     * — so `App\Models\Post` automatically maps to
     * `App\Policies\PostPolicy`. Set to false to require explicit
     * `Gate::policy()` registrations.
     */
    public bool $gateAutoDiscover = true;

    public string $policyNamespace = 'App\\Policies\\';

    /**
     * --------------------------------------------------------------------
     * Authentication Actions
     * --------------------------------------------------------------------
     * Specifies the class that represents an action to take after
     * the user logs in or registers a new account at the site.
     *
     * You must register actions in the order of the actions to be performed.
     *
     * Post-authentication actions triggered after login or register.
     * Set a key to null to disable the action for that event.
     *
     * Available action classes:
     * - Email2FA::class       — sends a 6-digit code by email (login)
     * - Totp2FA::class        — validates an RFC 6238 TOTP code (login)
     * - Webauthn2FA::class    — validates a WebAuthn/passkey assertion (login)
     * - EmailActivator::class — requires email confirmation before login (register)
     *
     * Only one action per event is supported.
     *
     * @var array<string, class-string<ActionInterface>|null>
     */
    public array $actions = [
        'register' => null,            // e.g. EmailActivator::class
        'login'    => null,            // e.g. Email2FA::class or Totp2FA::class
    ];

    /** USER & REGISTRATION */

    /**
     * --------------------------------------------------------------------
     * User Provider
     * --------------------------------------------------------------------
     * The name of the class that handles user persistence.
     * By default, this is the included UserModel, which
     * works with any of the database engines supported by CodeIgniter.
     * You can change it as long as they adhere to the
     * CodeIgniter\Shield\Models\UserModel.
     *
     * @var class-string<UserModel>
     */
    public string $userProvider = UserModel::class;

    /**
     * --------------------------------------------------------------------
     * Allows Registration
     * --------------------------------------------------------------------
     * Determines whether users can register for the site.
     */
    public bool $allowRegistration = true;

    /**
     * --------------------------------------------------------------------
     * Consent / Terms Documents
     * --------------------------------------------------------------------
     * Documents users accept (terms of service, privacy policy, marketing
     * opt-in...). Empty = feature off: no consent route, registration
     * unchanged. See docs/25-consent.md.
     *
     *   'terms'     => ['version' => '2026-01-01', 'required' => true, 'url' => '/terms', 'label' => 'Terms of Service'],
     *   'marketing' => ['version' => '1', 'required' => false],
     *
     * Bumping a version makes the `consent` filter ask for re-acceptance.
     *
     * @var array<string, array{version: string, required?: bool, url?: string, label?: string}>
     */
    public array $consentDocuments = [];

    /**
     * --------------------------------------------------------------------
     * Default Group
     * --------------------------------------------------------------------
     * The group that a newly registered user is added to.
     */
    public string $defaultGroup = 'user';

    /**
     * --------------------------------------------------------------------
     * Valid login fields
     * --------------------------------------------------------------------
     * Fields that are available to be used as credentials for login.
     */
    public array $validFields = [
        'email',
        // 'username',
    ];

    /**
     * --------------------------------------------------------------------
     * Personal Fields
     * --------------------------------------------------------------------
     * The NothingPersonalValidator prevents personal information from
     * being used in passwords. The email and username fields are always
     * considered by the validator. Do not enter those field names here.
     *
     * An extended User Entity might include other personal info such as
     * first and/or last names. $personalFields is where you can add
     * fields to be considered as "personal" by the NothingPersonalValidator.
     * For example:
     *     $personalFields = ['firstname', 'lastname'];
     */
    public array $personalFields = [];

    /**
     * --------------------------------------------------------------------
     * The validation rules for username
     * --------------------------------------------------------------------
     *
     * Do not use string rules like `required|valid_email`.
     *
     * @var array<string, array<int, string>|string>
     */
    public array $usernameValidationRules = [
        'label' => 'Auth.username',
        'rules' => [
            'required',
            'max_length[30]',
            'min_length[3]',
            'regex_match[/\A[a-zA-Z0-9\.]+\z/]',
        ],
    ];

    /**
     * --------------------------------------------------------------------
     * The validation rules for email
     * --------------------------------------------------------------------
     *
     * Do not use string rules like `required|valid_email`.
     *
     * @var array<string, array<int, string>|string>
     */
    public array $emailValidationRules = [
        'label' => 'Auth.email',
        'rules' => [
            'required',
            'max_length[254]',
            'valid_email',
        ],
    ];

    /** VIEWS & URLS */

    /**
     * --------------------------------------------------------------------
     * Views used by Auth Controllers
     * --------------------------------------------------------------------
     * Specify the views used by each auth controller.
     *
     * @var array<string, string> Expected keys:
     *                            'login', 'register', 'layout',
     *                            'action_email_2fa', 'action_email_2fa_verify', 'action_email_2fa_email',
     *                            'action_totp_2fa_verify', 'action_totp_setup_show', 'action_totp_setup_success',
     *                            'action_email_activate_show', 'action_email_activate_email',
     *                            'magic-link-login', 'magic-link-message', 'magic-link-email',
     *                            'password-reset-request', 'password-reset-message', 'password-reset-form', 'password-reset-email',
     *                            'force-password-reset',
     *                            'email-change-email',
     *                            'security_overview',
     *                            'security-change-password', 'security-change-email', 'security-confirm-email-change',
     *                            'security-delete-account', 'security-confirm-delete-account', 'security-account-delete-email',
     *                            'security-*-email' (SecurityNotifier notices)
     */
    public array $views = [
        'security_recovery_codes'     => '\\Daycry\\Auth\\Views\\security\\recovery_codes',
        'login'                       => '\Daycry\Auth\Views\login',
        'register'                    => '\Daycry\Auth\Views\register',
        'layout'                      => '\Daycry\Auth\Views\layout',
        'action_email_2fa'            => '\Daycry\Auth\Views\email_2fa_show',
        'action_email_2fa_verify'     => '\Daycry\Auth\Views\email_2fa_verify',
        'action_email_2fa_email'      => '\Daycry\Auth\Views\Email\email_2fa_email',
        'action_totp_2fa_verify'      => '\Daycry\Auth\Views\totp_2fa_verify',
        'action_totp_setup_show'      => '\Daycry\Auth\Views\totp_setup_show',
        'action_totp_setup_success'   => '\Daycry\Auth\Views\totp_setup_success',
        'action_email_activate_show'  => '\Daycry\Auth\Views\email_activate_show',
        'action_email_activate_email' => '\Daycry\Auth\Views\Email\email_activate_email',
        'magic-link-login'            => '\Daycry\Auth\Views\magic_link_form',
        'magic-link-message'          => '\Daycry\Auth\Views\magic_link_message',
        'magic-link-email'            => '\Daycry\Auth\Views\Email\magic_link_email',
        'magic-link-code'             => '\Daycry\Auth\Views\magic_link_code',
        'magic-link-code-email'       => '\Daycry\Auth\Views\Email\magic_link_code_email',
        // Password reset
        'password-reset-request' => '\Daycry\Auth\Views\password_reset_request',
        'password-reset-message' => '\Daycry\Auth\Views\password_reset_message',
        'password-reset-form'    => '\Daycry\Auth\Views\password_reset_form',
        'password-reset-email'   => '\Daycry\Auth\Views\Email\password_reset_email',
        // Force password reset (filter redirect)
        'force-password-reset' => '\Daycry\Auth\Views\force_password_reset',
        // Email change confirmation (sent to new address)
        'email-change-email' => '\Daycry\Auth\Views\Email\email_change_email',
        // User security overview (device sessions + TOTP status)
        'security_overview' => '\Daycry\Auth\Views\profile\security',
        // Self-service account management (UserSecurityController)
        'security-change-password'        => '\Daycry\Auth\Views\security\change_password',
        'security-change-email'           => '\Daycry\Auth\Views\security\change_email',
        'security-confirm-email-change'   => '\Daycry\Auth\Views\security\confirm_email_change',
        'security-delete-account'         => '\Daycry\Auth\Views\security\delete_account',
        'security-confirm-delete-account' => '\Daycry\Auth\Views\security\confirm_delete_account',
        'security-account-delete-email'   => '\Daycry\Auth\Views\Email\account_delete_email',
        // Security notification e-mails (SecurityNotifier)
        'security-password-changed-email'       => '\Daycry\Auth\Views\Email\security_notice_email',
        'security-email-change-requested-email' => '\Daycry\Auth\Views\Email\security_notice_email',
        'security-email-changed-email'          => '\Daycry\Auth\Views\Email\security_notice_email',
        'security-account-deleted-email'        => '\Daycry\Auth\Views\Email\security_notice_email',
        'security-totp-disabled-email'          => '\Daycry\Auth\Views\Email\security_notice_email',
        'security-suspicious-login-email'       => '\Daycry\Auth\Views\Email\suspicious_login_alert',
        // WebAuthn / passkeys
        'webauthn_setup'      => '\Daycry\Auth\Views\webauthn_setup',
        'webauthn_2fa_verify' => '\Daycry\Auth\Views\webauthn_2fa_verify',
        // SMS two-factor authentication (AuthSecurity::$smsTwoFactorEnabled)
        'action_sms_2fa'        => '\Daycry\Auth\Views\sms_2fa_show',
        'action_sms_2fa_verify' => '\Daycry\Auth\Views\sms_2fa_verify',
        'security_sms'          => '\Daycry\Auth\Views\security\sms_phone',
        // CAPTCHA widget partial (captcha_widget() helper)
        'captcha' => '\Daycry\Auth\Views\_captcha',
        // Consent / terms tracking
        'consent'        => '\Daycry\Auth\Views\consent',
        'consent-fields' => '\Daycry\Auth\Views\_consent_fields',
        // Administrator impersonation banner (impersonation_banner() helper)
        'impersonation_banner' => '\Daycry\Auth\Views\_impersonation_banner',
        // Organizations (Config\AuthOrganizations)
        'organization-invitation-email' => '\Daycry\Auth\Views\Email\organization_invitation_email',
        'sso-login'                     => '\Daycry\Auth\Views\sso_login',
        'sso-saml-bounce'               => '\Daycry\Auth\Views\sso_saml_bounce',
        // OpenID Connect provider (AuthIdentityProvider)
        'oidc_consent' => '\Daycry\Auth\Views\oidc\consent',
        'oidc_error'   => '\Daycry\Auth\Views\oidc\error',
        'oidc_logout'  => '\Daycry\Auth\Views\oidc\logout',
        'oidc_apps'    => '\Daycry\Auth\Views\oidc\apps',
    ];

    /**
     * --------------------------------------------------------------------
     * Redirect URLs
     * --------------------------------------------------------------------
     * The default URL that a user will be redirected to after various auth
     * actions. This can be either of the following:
     *
     * 1. An absolute URL. E.g. http://example.com OR https://example.com
     * 2. A named route that can be accessed using `route_to()` or `url_to()`
     * 3. A URI path within the application. e.g 'admin', 'login', 'expath'
     *
     * If you need more flexibility you can override the `getUrl()` method
     * to apply any logic you may need.
     */
    public array $redirects = [
        'register'          => '/',
        'login'             => '/',
        'logout'            => 'login',
        'force_reset'       => 'auth/force-reset',
        'permission_denied' => '/',
        'group_denied'      => '/',
    ];

    /** Routes definition */
    /**
     * Filters applied to generated route groups. Set a group to false to opt
     * out, or pass routeFilters to auth()->routes() for a local override.
     * A group override takes precedence over a named route and the wildcard.
     * The auth mode limits each client network and route independently.
     *
     * @var array<string, false|list<string>|string>
     */
    public array $routeFilters = [
        '*'                  => 'rates:auth',
        'scim'               => false,
        'oidc-token'         => 'rates:oidc',
        'oidc-revoke'        => 'rates:oidc',
        'oidc-userinfo'      => 'rates:oidc',
        'oidc-userinfo-post' => 'rates:oidc',
    ];

    public array $routes = [
        'register' => [
            [
                'get',
                'register',
                'RegisterController::registerView',
                'register', // Route name
            ],
            [
                'post',
                'register',
                'RegisterController::registerAction',
            ],
        ],
        'login' => [
            [
                'get',
                'login',
                'LoginController::loginView',
                'login', // Route name
            ],
            [
                'post',
                'login',
                'LoginController::loginAction',
            ],
        ],
        'magic-link' => [
            [
                'get',
                'login/magic-link',
                'MagicLinkController::loginView',
                'magic-link',        // Route name
            ],
            [
                'post',
                'login/magic-link',
                'MagicLinkController::loginAction',
            ],
            [
                'get',
                'login/magic-link/message',
                'MagicLinkController::messageView',
                'magic-link-message', // Route name
            ],
            [
                'get',
                'login/verify-magic-link',
                'MagicLinkController::verify',
                'verify-magic-link', // Route name
            ],
            [
                'get',
                'login/magic-link/code',
                'MagicLinkController::codeView',
                'magic-link-code', // Route name
            ],
            [
                'post',
                'login/magic-link/code',
                'MagicLinkController::verifyCode',
            ],
        ],
        'logout' => [
            [
                'get',
                'logout',
                'LoginController::logoutAction',
                'logout', // Route name
            ],
        ],
        'auth-actions' => [
            [
                'get',
                'auth/a/show',
                'ActionController::show',
                'auth-action-show', // Route name
            ],
            [
                'post',
                'auth/a/handle',
                'ActionController::handle',
                'auth-action-handle', // Route name
            ],
            [
                'post',
                'auth/a/verify',
                'ActionController::verify',
                'auth-action-verify', // Route name
            ],
        ],
        'oauth' => [
            [
                'get',
                'oauth/login/(:segment)', // Provider (azure, google, etc)
                'OauthController::redirect/$1',
                'oauth-login',
            ],
            [
                'get',
                'oauth/callback/(:segment)', // Provider (azure, google, etc)
                'OauthController::callback/$1',
                'oauth-callback',
            ],
            [
                'get',
                'oauth/link/(:segment)', // Link a provider to the logged-in user
                'OauthController::link/$1',
                'oauth-link',
            ],
        ],
        'password-reset' => [
            [
                'get',
                'password-reset',
                'PasswordResetController::requestView',
                'password-reset-request',
            ],
            [
                'post',
                'password-reset',
                'PasswordResetController::requestAction',
            ],
            [
                'get',
                'password-reset/message',
                'PasswordResetController::messageView',
                'password-reset-message',
            ],
            [
                'get',
                'password-reset/verify',
                'PasswordResetController::resetView',
                'password-reset-verify',
            ],
            [
                'post',
                'password-reset/verify',
                'PasswordResetController::resetAction',
            ],
        ],
        'force-reset' => [
            [
                'get',
                'auth/force-reset',
                'ForcePasswordResetController::showView',
                'force-reset',
            ],
            [
                'post',
                'auth/force-reset',
                'ForcePasswordResetController::resetAction',
            ],
        ],
        'jwt' => [
            [
                'post',
                'auth/jwt/login',
                'JwtController::login',
                'jwt-login',
            ],
            [
                'post',
                'auth/jwt/refresh',
                'JwtController::refresh',
                'jwt-refresh',
            ],
            [
                'post',
                'auth/jwt/logout',
                'JwtController::logout',
                'jwt-logout',
            ],
        ],
        'security' => [
            ['get', 'account/security', 'UserSecurityController::index', 'security', 'auth:session'],
            ['post', 'account/security/sessions/revoke', 'UserSecurityController::revokeSession', 'security-revoke-session', 'auth:session'],
            ['post', 'account/security/sessions/revoke-all', 'UserSecurityController::revokeAllSessions', 'security-revoke-all', 'auth:session'],
            ['get', 'account/security/totp/setup', 'UserSecurityController::totpSetup', 'totp-setup', 'auth:session'],
            ['post', 'account/security/totp/setup/confirm', 'UserSecurityController::totpSetupConfirm', 'totp-setup-confirm', 'auth:session'],
            ['post', 'account/security/totp/disable', 'UserSecurityController::totpDisable', 'totp-disable', 'auth:session'],
            ['get', 'account/security/activity', 'UserSecurityController::loginActivity', 'security-activity', 'auth:session'],
            ['get', 'account/security/password', 'UserSecurityController::changePasswordView', 'security-change-password', 'auth:session'],
            ['post', 'account/security/password', 'UserSecurityController::changePassword', 'security-change-password-action', 'auth:session'],
            ['get', 'account/security/email', 'UserSecurityController::changeEmailView', 'security-change-email', 'auth:session'],
            ['post', 'account/security/email', 'UserSecurityController::changeEmail', 'security-change-email-action', 'auth:session'],
            ['get', 'account/security/email/confirm', 'UserSecurityController::confirmEmailChangeView', 'security-confirm-email', 'auth:session'],
            ['post', 'account/security/email/confirm', 'UserSecurityController::confirmEmailChange', 'security-confirm-email-action', 'auth:session'],
            ['post', 'account/security/oauth/(:segment)/unlink', 'UserSecurityController::unlinkOauth/$1', 'security-unlink-oauth', 'auth:session'],
            ['get', 'account/security/delete', 'UserSecurityController::deleteAccountView', 'security-delete-account', 'auth:session'],
            ['post', 'account/security/delete', 'UserSecurityController::deleteAccount', 'security-delete-account-action', 'auth:session'],
            ['get', 'account/security/delete/confirm', 'UserSecurityController::confirmDeleteAccountView', 'security-confirm-delete', 'auth:session'],
            ['post', 'account/security/delete/confirm', 'UserSecurityController::confirmDeleteAccount', 'security-confirm-delete-action', 'auth:session'],
            ['get', 'account/security/recovery-codes', 'UserSecurityController::recoveryCodesView', 'security-recovery-codes', 'auth:session'],
            ['post', 'account/security/recovery-codes', 'UserSecurityController::regenerateRecoveryCodes', 'security-regenerate-recovery-codes', 'auth:session'],
            ['post', 'account/security/export', 'UserSecurityController::exportData', 'security-export', 'auth:session'],
        ],
        'password-confirm' => [
            ['get', 'auth/confirm-password', 'UserSecurityController::confirmPasswordView', 'password-confirm-show', 'auth:session'],
            ['post', 'auth/confirm-password', 'UserSecurityController::confirmPasswordAction', 'password-confirm', 'auth:session'],
            ['post', 'auth/confirm-password/options', 'UserSecurityController::passwordConfirmOptions', 'password-confirm-options', 'auth:session'],
        ],
        'consent' => [
            ['get', 'account/consent', 'ConsentController::show', 'consent', 'auth:session'],
            ['post', 'account/consent', 'ConsentController::update', 'consent-action', 'auth:session'],
        ],
        'impersonation' => [
            ['post', 'auth/impersonate/stop', 'ImpersonationController::stop', 'impersonate-stop', 'auth:session'],
        ],
        'webauthn' => [
            ['get', 'webauthn/credentials/sync', 'WebAuthnController::credentialSignals', 'webauthn-credential-sync', 'auth:session'],
            ['post', 'webauthn/register/options', 'WebAuthnController::registerOptions', 'webauthn-register-options'],
            ['post', 'webauthn/register/verify', 'WebAuthnController::registerVerify', 'webauthn-register-verify'],
            ['post', 'webauthn/login/options', 'WebAuthnController::loginOptions', 'webauthn-login-options'],
            ['post', 'webauthn/login/verify', 'WebAuthnController::loginVerify', 'webauthn-login-verify'],
            ['post', 'webauthn/2fa/options', 'WebAuthnController::twoFactorOptions', 'webauthn-2fa-options'],
            ['post', 'webauthn/credentials/(:segment)/delete', 'WebAuthnController::deleteCredential/$1', 'webauthn-credential-delete'],
        ],
        // SMS 2FA phone enrolment — registered only when AuthSecurity::$smsTwoFactorEnabled is true.
        'sms' => [
            ['get', 'account/security/phone', 'UserSecurityController::smsPhoneView', 'security-sms', 'auth:session'],
            ['post', 'account/security/phone', 'UserSecurityController::smsPhoneAdd', 'security-sms-add', 'auth:session'],
            ['post', 'account/security/phone/verify', 'UserSecurityController::smsPhoneVerify', 'security-sms-verify', 'auth:session'],
            ['post', 'account/security/phone/resend', 'UserSecurityController::smsPhoneResend', 'security-sms-resend', 'auth:session'],
            ['post', 'account/security/phone/remove', 'UserSecurityController::smsPhoneRemove', 'security-sms-remove', 'auth:session'],
        ],
        // Machine-to-machine endpoints: registered only when their feature is
        // enabled; exempt them from the CSRF filter (docs/29, docs/31).
        'introspection' => [
            ['post', 'auth/introspect', 'IntrospectionController::introspect', 'token-introspection'],
        ],
        'oauth-backchannel' => [
            ['post', 'oauth/backchannel-logout/(:segment)', 'OidcLogoutController::backchannel/$1', 'oauth-backchannel-logout'],
        ],
        // Registered only when AuthOrganizations::$enabled is true.
        'organizations' => [
            ['get', 'organizations', 'OrganizationController::index', 'organizations', 'chain'],
            ['post', 'organizations', 'OrganizationController::create', 'organization-create', 'chain'],
            ['get', 'organizations/invitations/accept', 'OrganizationController::invitation', 'organization-invitation-accept', 'chain'],
            ['post', 'organizations/invitations/accept', 'OrganizationController::acceptInvitation', 'organization-invitation-accept-action', 'chain'],
            ['get', 'organizations/(:segment)', 'OrganizationController::show/$1', 'organization-show', 'chain'],
            ['post', 'organizations/(:segment)', 'OrganizationController::update/$1', 'organization-update', 'chain'],
            ['post', 'organizations/(:segment)/delete', 'OrganizationController::delete/$1', 'organization-delete', 'chain'],
            ['post', 'organizations/(:segment)/switch', 'OrganizationController::switch/$1', 'organization-switch', 'chain'],
            ['get', 'organizations/(:segment)/members', 'OrganizationController::members/$1', 'organization-members', 'chain'],
            ['post', 'organizations/(:segment)/members/(:segment)/role', 'OrganizationController::changeRole/$1/$2', 'organization-member-role', 'chain'],
            ['post', 'organizations/(:segment)/members/(:segment)/remove', 'OrganizationController::removeMember/$1/$2', 'organization-member-remove', 'chain'],
            ['get', 'organizations/(:segment)/invitations', 'OrganizationController::invitations/$1', 'organization-invitations', 'chain'],
            ['post', 'organizations/(:segment)/invitations', 'OrganizationController::invite/$1', 'organization-invite', 'chain'],
            ['post', 'organizations/(:segment)/invitations/(:segment)/revoke', 'OrganizationController::revokeInvitation/$1/$2', 'organization-invitation-revoke', 'chain'],
        ],
        // Enterprise SSO: registered only when AuthOrganizations::$enabled and
        // $ssoEnabled are true. CSRF-exempt the SAML ACS (sso/saml/*/acs).
        'sso' => [
            ['get', 'sso/login', 'SsoController::loginView', 'sso-login'],
            ['post', 'sso/login', 'SsoController::login', 'sso-login-action'],
            ['get', 'sso/oidc/(:segment)/callback', 'SsoController::oidcCallback/$1', 'sso-oidc-callback'],
            ['post', 'sso/saml/(:segment)/acs', 'SsoController::samlAcs/$1', 'sso-saml-acs'],
            ['get', 'sso/saml/(:segment)/metadata', 'SsoController::samlMetadata/$1', 'sso-saml-metadata'],
            ['get', 'sso/(:segment)', 'SsoController::start/$1', 'sso-start'],
        ],
        // SCIM 2.0 (machine-to-machine, bearer token): registered only when
        // AuthOrganizations::$enabled and $scimEnabled are true. CSRF-exempt it.
        'scim' => [
            ['get', 'scim/v2/ServiceProviderConfig', 'ScimController::serviceProviderConfig', 'scim-service-provider-config'],
            ['get', 'scim/v2/ResourceTypes', 'ScimController::resourceTypes', 'scim-resource-types'],
            ['get', 'scim/v2/ResourceTypes/(:segment)', 'ScimController::resourceTypes/$1', 'scim-resource-type'],
            ['get', 'scim/v2/Schemas', 'ScimController::schemas', 'scim-schemas'],
            ['get', 'scim/v2/Schemas/(:segment)', 'ScimController::schemas/$1', 'scim-schema'],
            ['get', 'scim/v2/Users', 'ScimController::users', 'scim-users'],
            ['post', 'scim/v2/Users', 'ScimController::createUser', 'scim-user-create'],
            ['get', 'scim/v2/Users/(:segment)', 'ScimController::user/$1', 'scim-user'],
            ['put', 'scim/v2/Users/(:segment)', 'ScimController::replaceUser/$1', 'scim-user-replace'],
            ['patch', 'scim/v2/Users/(:segment)', 'ScimController::patchUser/$1', 'scim-user-patch'],
            ['delete', 'scim/v2/Users/(:segment)', 'ScimController::deleteUser/$1', 'scim-user-delete'],
            ['get', 'scim/v2/Groups', 'ScimController::groups', 'scim-groups'],
            ['get', 'scim/v2/Groups/(:segment)', 'ScimController::group/$1', 'scim-group'],
            ['patch', 'scim/v2/Groups/(:segment)', 'ScimController::patchGroup/$1', 'scim-group-patch'],
        ],
        // OpenID Connect provider. Registered only when
        // AuthIdentityProvider::$enabled is true. oauth2/token, oauth2/revoke
        // and oauth2/userinfo are machine-to-machine: exempt them from CSRF.
        'oidc' => [
            ['get', '.well-known/openid-configuration', 'OidcController::discovery', 'oidc-discovery'],
            ['get', 'oauth2/jwks', 'OidcController::jwks', 'oidc-jwks'],
            ['get', 'oauth2/authorize', 'OidcController::authorize', 'oidc-authorize'],
            ['get', 'oauth2/authorize/resume/(:segment)', 'OidcController::resume/$1', 'oidc-authorize-resume'],
            ['post', 'oauth2/authorize/consent', 'OidcController::consent', 'oidc-consent'],
            ['post', 'oauth2/token', 'OidcController::token', 'oidc-token'],
            ['get', 'oauth2/userinfo', 'OidcController::userinfo', 'oidc-userinfo'],
            ['post', 'oauth2/userinfo', 'OidcController::userinfo', 'oidc-userinfo-post'],
            ['post', 'oauth2/revoke', 'OidcController::revoke', 'oidc-revoke'],
            ['get', 'oauth2/logout', 'OidcController::logout', 'oidc-logout'],
            ['post', 'oauth2/logout', 'OidcController::confirmLogout', 'oidc-logout-confirm'],
            ['get', 'account/security/apps', 'OidcAppsController::index', 'oidc-apps', 'auth:session'],
            ['post', 'account/security/apps/(:segment)/revoke', 'OidcAppsController::revoke/$1', 'oidc-apps-revoke', 'auth:session'],
        ],
    ];

    /** DISCOVERY */

    /**
     * --------------------------------------------------------------------
     * Controller Discovery
     * --------------------------------------------------------------------
     * Set to TRUE to enable auto-discovery of API controllers to fill the
     * endpoints table (uses daycry/class-finder, installed with this package).
     *
     * Ex: $namespaceScope = ['\Api\Controllers\Class', '\App\Controllers\Class'];
     */
    public bool $enableDiscovery = false;

    /**
     * @var list<string>
     */
    public array $namespaceScope = ['\Daycry\Auth\Controllers'];

    /**
     * Exclude methods from discovery.
     * Useful for trait methods or framework base methods.
     *
     * @var list<string>
     */
    public array $excludeMethods = ['initController', '_remap'];

    /**
     * Returns the URL of the login page.
     * Used to redirect back to login on error or when auth is required.
     */
    public function loginRoute(): string
    {
        return $this->getUrl('login');
    }

    /**
     * Returns the URL of the registration page.
     * Used to redirect back to register on validation errors.
     */
    public function registerRoute(): string
    {
        return $this->getUrl('register');
    }

    /**
     * Alias for loginRoute(). Returns the URL of the login page.
     */
    public function loginPage(): string
    {
        return $this->loginRoute();
    }

    /**
     * Returns the URL that a user should be redirected
     * to after a successful login.
     */
    public function loginRedirect(): string
    {
        $session = session();
        $url     = $session->getTempdata('beforeLoginUrl') ?? setting('Auth.redirects')['login'];

        return $this->getUrl($url);
    }

    /**
     * Returns the URL that a user should be redirected
     * to after they are logged out.
     */
    public function logoutRedirect(): string
    {
        $url = setting('Auth.redirects')['logout'];

        return $this->getUrl($url);
    }

    /**
     * Returns the URL the user should be redirected to
     * after a successful registration.
     */
    public function registerRedirect(): string
    {
        $url = setting('Auth.redirects')['register'];

        return $this->getUrl($url);
    }

    /**
     * Returns the URL the user should be redirected to
     * if force_reset identity is set to true.
     */
    public function forcePasswordResetRedirect(): string
    {
        $url = setting('Auth.redirects')['force_reset'];

        return $this->getUrl($url);
    }

    /**
     * Returns the URL the user should be redirected to
     * if permission denied.
     */
    public function permissionDeniedRedirect(): string
    {
        $url = setting('Auth.redirects')['permission_denied'];

        return $this->getUrl($url);
    }

    /**
     * Returns the URL the user should be redirected to
     * if group denied.
     */
    public function groupDeniedRedirect(): string
    {
        $url = setting('Auth.redirects')['group_denied'];

        return $this->getUrl($url);
    }

    /**
     * Accepts a string which can be an absolute URL or
     * a named route or just a URI path, and returns the
     * full path.
     *
     * @param string $url an absolute URL or a named route or just URI path
     */
    protected function getUrl(string $url): string
    {
        return match (true) {
            // URL begins with 'http' or 'https'. E.g. http://example.com
            str_starts_with($url, 'http://') || str_starts_with($url, 'https://') => $url,
            // URL is a named-route
            route_to($url) !== false => rtrim(url_to($url), '/ '),
            // URL is a route (URI path)
            default => rtrim(site_url($url), '/ '),
        };
    }
}
