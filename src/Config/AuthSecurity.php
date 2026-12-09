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
use Daycry\Auth\Authentication\Passwords\CompositionValidator;
use Daycry\Auth\Authentication\Passwords\DictionaryValidator;
use Daycry\Auth\Authentication\Passwords\NothingPersonalValidator;
use Daycry\Auth\Interfaces\PasswordValidatorInterface;

class AuthSecurity extends BaseConfig
{
    /**
     * ////////////////////////////////////////////////////////////////////
     * LOGGING
     * ////////////////////////////////////////////////////////////////////
     */

    // Constants for Record Login Attempts. Do not change.
    public const RECORD_LOGIN_ATTEMPT_NONE    = 0; // Do not record at all
    public const RECORD_LOGIN_ATTEMPT_FAILURE = 1; // Record only failures
    public const RECORD_LOGIN_ATTEMPT_ALL     = 2; // Record all login attempts

    public int $recordLoginAttempt = AuthSecurity::RECORD_LOGIN_ATTEMPT_ALL;

    /**
     * --------------------------------------------------------------------
     * Record Last Active Date
     * --------------------------------------------------------------------
     * If true, will always update the `last_active` datetime for the
     * logged-in user on every page request.
     * This feature only works when session/tokens filter is active.
     */
    public bool $recordActiveDate = true;

    /**
     * --------------------------------------------------------------------
     * AUTH Logs
     * --------------------------------------------------------------------
     * When set to TRUE, auth events are written to the database log.
     */
    public bool $enableLogs = false;

    /** PASSWORD POLICY */

    /**
     * --------------------------------------------------------------------
     * Minimum Password Length
     * --------------------------------------------------------------------
     * The minimum length that a password must be to be accepted.
     * Recommended minimum value by NIST = 8 characters.
     */
    public int $minimumPasswordLength = 8;

    /**
     * --------------------------------------------------------------------
     * Minimum Password Length for Single-Factor Accounts
     * --------------------------------------------------------------------
     * NIST SP 800-63B-4 §3.1.1.2 asks for at least 15 characters when the
     * password is the *only* authenticator, and accepts 8 when it is part of
     * a multi-factor login. When this value is > 0, creating or changing a
     * password (register, reset, force-reset, self-service change/set, CLI)
     * requires at least this many characters unless the account has a
     * confirmed second factor (confirmed TOTP, an active passkey while
     * WebAuthn is enabled, a verified SMS phone while SMS 2FA is enabled) or
     * mandatory MFA applies to it. New registrations have no factor yet, so
     * the longer minimum applies to them.
     *
     * 0 = off (only $minimumPasswordLength applies). NIST profile: 15.
     */
    public int $minimumPasswordLengthSingleFactor = 0;

    /**
     * --------------------------------------------------------------------
     * Password Check Helpers
     * --------------------------------------------------------------------
     * The PasswordValidator class runs the password through all of these
     * classes, each getting the opportunity to pass/fail the password.
     * You can add custom classes as long as they adhere to the
     * Daycry\Auth\Interfaces\PasswordValidatorInterface.
     *
     * @var list<class-string<PasswordValidatorInterface>>
     */
    public array $passwordValidators = [
        CompositionValidator::class,
        NothingPersonalValidator::class,
        DictionaryValidator::class,
        // PwnedValidator::class,
    ];

    /**
     * --------------------------------------------------------------------
     * Password / Username Similarity
     * --------------------------------------------------------------------
     * Among other things, the NothingPersonalValidator checks the
     * amount of sameness between the password and username.
     * Passwords that are too much like the username are invalid.
     *
     * The value set for $maxSimilarity represents the maximum percentage
     * of similarity at which the password will be accepted. In other words, any
     * calculated similarity equal to, or greater than $maxSimilarity
     * is rejected.
     *
     * The accepted range is 0-100, with 0 (zero) meaning don't check similarity.
     * The suggested value for $maxSimilarity is 50.
     *
     * To disable similarity checking set the value to 0.
     *     public $maxSimilarity = 0;
     */
    public int $maxSimilarity = 50;

    /**
     * --------------------------------------------------------------------
     * Hashing Algorithm to use
     * --------------------------------------------------------------------
     * Valid values are
     * - PASSWORD_DEFAULT (default)
     * - PASSWORD_BCRYPT
     * - PASSWORD_ARGON2I  - As of PHP 7.2 only if compiled with support for it
     * - PASSWORD_ARGON2ID - As of PHP 7.3 only if compiled with support for it
     */
    public string $hashAlgorithm = PASSWORD_DEFAULT;

    /**
     * --------------------------------------------------------------------
     * ARGON2I/ARGON2ID Algorithm options
     * --------------------------------------------------------------------
     * The ARGON2I method of hashing allows you to define the "memory_cost",
     * the "time_cost" and the number of "threads", whenever a password hash is
     * created.
     */
    public int $hashMemoryCost = 65536; // PASSWORD_ARGON2_DEFAULT_MEMORY_COST;

    public int $hashTimeCost = 4;   // PASSWORD_ARGON2_DEFAULT_TIME_COST;
    public int $hashThreads  = 1;   // PASSWORD_ARGON2_DEFAULT_THREADS;

    /**
     * --------------------------------------------------------------------
     * BCRYPT Algorithm options
     * --------------------------------------------------------------------
     * The BCRYPT method of hashing allows you to define the "cost"
     * or number of iterations made, whenever a password hash is created.
     * This defaults to a value of 12 which is an acceptable number.
     *
     * Valid range is between 4 - 31.
     */
    public int $hashCost = 12;

    /**
     * If you need to support passwords saved in versions prior to Shield v1.0.0-beta.4.
     * set this to true.
     *
     * @deprecated This is only for backward compatibility.
     */
    public bool $supportOldDangerousPassword = false;

    /** ACCOUNT LOCKOUT */

    /**
     * --------------------------------------------------------------------
     * Per-user Login Lockout
     * --------------------------------------------------------------------
     * Locks an individual user account after N consecutive failed login
     * attempts, regardless of the source IP address.
     *
     * $userMaxAttempts  Maximum consecutive failures before the account
     *                   is locked. 0 = disabled.
     * $userLockoutTime  Seconds the account stays locked after lockout.
     */
    public int $userMaxAttempts = 5;

    public int $userLockoutTime = 3600;

    /**
     * --------------------------------------------------------------------
     * IP-Based Invalid Attempt Blocking
     * --------------------------------------------------------------------
     * Blocks IPs that exceed the maximum number of failed login attempts.
     */
    public bool $enableInvalidAttempts = false;

    public int $maxAttempts = 10;
    public int $timeBlocked = 3600;

    /** RATE LIMITING */

    /**
     * --------------------------------------------------------------------
     * Rate Limiting Control
     * --------------------------------------------------------------------
     * Available methods:
     * 'IP_ADDRESS'   — limit per IP address
     * 'USER'         — limit per user
     * 'METHOD_NAME'  — limit on method calls
     * 'ROUTED_URL'   — limit on the routed URL
     */
    public string $limitMethod = 'METHOD_NAME';

    public int $requestLimit = 10;
    public int $timeLimit    = MINUTE;

    /** TOKEN & LINK LIFETIMES */

    /**
     * --------------------------------------------------------------------
     * Access Token
     * --------------------------------------------------------------------
     */
    public bool $accessTokenEnabled = false;

    public int $unusedAccessTokenLifetime = YEAR;
    public bool $strictApiAndAuth         = false;

    /**
     * --------------------------------------------------------------------
     * Access Token last_used_at Throttle
     * --------------------------------------------------------------------
     * Minimum number of seconds between two consecutive `last_used_at`
     * writes for the same access token. Avoids one DB write per request
     * for high-traffic API tokens.
     *
     * 0 disables throttling (writes on every request).
     */
    public int $tokenLastUsedThrottle = 60;

    /**
     * --------------------------------------------------------------------
     * Gate → RBAC fallback
     * --------------------------------------------------------------------
     * When true, a Gate ability that looks like an RBAC permission (contains a
     * scope, e.g. `users.edit`) and has no registered closure or policy falls
     * back to the user's RBAC permissions via User::can(). This makes the
     * `gate:` and `permission:` filters share semantics. Set false to keep the
     * Gate and RBAC systems fully independent.
     */
    public bool $gateFallbackToRbac = true;

    /**
     * --------------------------------------------------------------------
     * users.last_active Throttle
     * --------------------------------------------------------------------
     * Minimum number of seconds between two consecutive `last_active` writes
     * for the same user (see $recordActiveDate). Avoids one users-table
     * UPDATE per request on the authenticated hot path.
     *
     * 0 disables throttling (writes on every request, the legacy behaviour).
     */
    public int $activeDateThrottle = 60;

    /**
     * --------------------------------------------------------------------
     * Allow Magic Link Logins
     * --------------------------------------------------------------------
     * If true, will allow the use of "magic links" sent via the email
     * as a way to log a user in without the need for a password.
     */
    public bool $allowMagicLinkLogins = true;

    /**
     * --------------------------------------------------------------------
     * Magic Link Lifetime
     * --------------------------------------------------------------------
     * Specifies the amount of time, in seconds, that a magic link is valid.
     */
    public int $magicLinkLifetime = HOUR;

    /**
     * --------------------------------------------------------------------
     * Passwordless email login — delivery modes
     * --------------------------------------------------------------------
     * The passwordless email login (gated by $allowMagicLinkLogins) can
     * deliver a clickable link, a 6-digit code, or both. Disable a mode to
     * hide its button on the login form.
     */
    public bool $magicLinkEnableLink = true;

    public bool $magicLinkEnableCode = true;

    /**
     * --------------------------------------------------------------------
     * Magic Code Lifetime
     * --------------------------------------------------------------------
     * How long an emailed 6-digit login code stays valid, in seconds.
     * Kept short (codes are single-use and session-bound).
     */
    public int $magicCodeLifetime = 10 * MINUTE;

    /**
     * --------------------------------------------------------------------
     * Password Reset Lifetime
     * --------------------------------------------------------------------
     * Specifies the amount of time, in seconds, that a password reset
     * token is valid.
     */
    public int $passwordResetLifetime = HOUR;

    /**
     * --------------------------------------------------------------------
     * Self-service confirmation link lifetime
     * --------------------------------------------------------------------
     * How long, in seconds, the e-mail-change and account-deletion
     * confirmation links sent by UserSecurityController stay valid.
     */
    public int $emailChangeLifetime = HOUR;

    /**
     * --------------------------------------------------------------------
     * JWT Refresh Token Lifetime
     * --------------------------------------------------------------------
     * Specifies how long (in seconds) a JWT refresh token is valid.
     */
    public int $jwtRefreshLifetime = 30 * DAY;

    /** TOTP & PERMISSION CACHE */

    /**
     * --------------------------------------------------------------------
     * TOTP 2FA
     * --------------------------------------------------------------------
     * Name shown in the authenticator app next to the account.
     * Usually your application or company name.
     */
    public string $totpIssuer = 'My App';

    /**
     * --------------------------------------------------------------------
     * TOTP Verification Window
     * --------------------------------------------------------------------
     * Number of 30-second steps to accept on either side of the current
     * timestamp when verifying a TOTP code. 1 = ±30s on each side
     * (RFC 6238 default), allowing for minor clock drift.
     *
     * Higher values relax verification (worse security); lower values
     * tighten it (worse UX under clock skew).
     */
    public int $totpWindow = 1;

    /**
     * --------------------------------------------------------------------
     * Trusted Device Lifetime
     * --------------------------------------------------------------------
     * When > 0, users can opt in to "trust this device" during 2FA. The
     * device's DeviceSession is marked trusted for this many seconds; on
     * subsequent logins from the same device (matched via signed cookie
     * + DB session UUID) the 2FA challenge is skipped.
     *
     * 0 = feature disabled (always require 2FA when configured).
     */
    public int $trustedDeviceLifetime = 30 * DAY;

    /**
     * --------------------------------------------------------------------
     * Trusted Device Actions
     * --------------------------------------------------------------------
     * The 2FA login actions (by their identity type) that offer the "trust
     * this device" checkbox and skip their challenge on a trusted device:
     * 'totp' (Totp2FA), 'email_2fa' (Email2FA), 'webauthn' (Webauthn2FA),
     * 'sms_2fa' (Sms2FA). Requires device-session tracking. Defaults to TOTP
     * only, the behaviour of earlier releases.
     *
     * @var list<string>
     */
    public array $trustedDeviceActions = ['totp'];

    /**
     * --------------------------------------------------------------------
     * Permission & Group Cache
     * --------------------------------------------------------------------
     * When enabled, user groups and permissions are stored in the CI4
     * cache service to avoid repeated DB queries on every request.
     *
     * **STRONGLY RECOMMENDED in production.** With caching disabled every
     * `$user->can()`, `inGroup()`, `hasPermission()` call hits the DB
     * (groups + permissions + group permissions). The cache is invalidated
     * automatically when assignments change.
     *
     * Disabled by default to keep BC with installs that have not configured
     * a cache backend. Override in `app/Config/AuthSecurity.php`:
     *
     *     public bool $permissionCacheEnabled = true;
     *
     * - permissionCacheEnabled  Enable/disable caching (default: false)
     * - permissionCacheTTL      Seconds before the cache expires (default: 300)
     */
    public bool $permissionCacheEnabled = false;

    public int $permissionCacheTTL = 300;

    /**
     * --------------------------------------------------------------------
     * Remember-Me Purge Chance
     * --------------------------------------------------------------------
     * Probability (1–100) that expired remember-me tokens are purged inline
     * on login. 0 = never purge on the request path (the default).
     *
     * Purging is table maintenance, not a security control — expiry is always
     * enforced when a token is validated (see RememberMe::checkRememberMeToken()),
     * so an unpurged expired token can never authenticate. Prefer scheduling the
     * `php spark auth:purge` command instead of paying purge latency (and a
     * full-table scan) on a fraction of interactive logins.
     */
    public int $rememberMePurgeChance = 0;

    /**
     * --------------------------------------------------------------------
     * Pwned Passwords API URL
     * --------------------------------------------------------------------
     * Base URI for the Have I Been Pwned passwords range API.
     */
    public string $pwnedPasswordsApiUrl = 'https://api.pwnedpasswords.com/';

    /**
     * --------------------------------------------------------------------
     * Pwned Passwords Timeouts
     * --------------------------------------------------------------------
     * Timeouts (in seconds) for the HTTP call to the HaveIBeenPwned
     * Passwords range API. Keep these short to avoid blocking
     * registration / password-change flows when the API is slow.
     */
    public float $pwnedPasswordsConnectTimeout = 1.0;

    public float $pwnedPasswordsTimeout = 3.0;

    /**
     * --------------------------------------------------------------------
     * Recheck Pwned Password On Login
     * --------------------------------------------------------------------
     * When true, after a successful password verification on login the
     * password is rechecked against the HIBP range API. If the password
     * appears in a known breach corpus, `force_reset` is set on the user's
     * email_password identity so the next request redirects to the force
     * password reset flow.
     *
     * Disabled by default: extra HTTP call per login adds latency and a
     * dependency on an external service. Enable in production only when
     * the timeouts above are tuned and HIBP is reachable.
     */
    public bool $recheckPwnedOnLogin = false;

    /**
     * --------------------------------------------------------------------
     * Password History (prevent reuse)
     * --------------------------------------------------------------------
     * Number of recent password hashes retained per user. The
     * {@see \Daycry\Auth\Authentication\Passwords\HistoryValidator} rejects
     * any new password matching one of the last N hashes.
     *
     * 0 = feature disabled (no history kept, no reuse check).
     */
    public int $passwordHistorySize = 0;

    /**
     * --------------------------------------------------------------------
     * Password Maximum Age (rotation policy)
     * --------------------------------------------------------------------
     * When > 0, the {@see \Daycry\Auth\Filters\PasswordAgeFilter} forces a
     * password reset once a user's `password_changed_at` is older than this
     * many seconds.
     *
     * 0 = passwords never expire.
     */
    public int $passwordMaxAge = 0;

    /**
     * --------------------------------------------------------------------
     * Suspicious Login Alerts
     * --------------------------------------------------------------------
     * When true, every successful login runs the
     * {@see \Daycry\Auth\Authentication\Services\SuspiciousLoginDetector}
     * and fires `suspicious-login` event + audit log entry whenever the
     * IP or User-Agent does not match the user's recent history.
     *
     * With $securityNotificationEmails on, the library e-mails the user on a
     * flag (src/Config/Events.php). Add your own `Events::on('suspicious-login',
     * ...)` handler for anything else (alerting oncall, ...).
     */
    public bool $suspiciousLoginAlerts = false;

    /**
     * --------------------------------------------------------------------
     * Security notification e-mails
     * --------------------------------------------------------------------
     * Master switch for the first-party security e-mails sent by
     * {@see \Daycry\Auth\Libraries\SecurityNotifier}: password changed,
     * e-mail change requested / done, account deleted, two-factor disabled,
     * and (with $suspiciousLoginAlerts) suspicious sign-in. A delivery
     * failure is logged and never breaks the action that triggered it.
     */
    public bool $securityNotificationEmails = true;

    /**
     * --------------------------------------------------------------------
     * Password Confirmation Lifetime ("sudo mode")
     * --------------------------------------------------------------------
     * When the `password-confirm` filter is applied to a route, the user
     * must have confirmed their password within this many seconds for the
     * request to proceed. After the window expires, they are bounced to
     * /auth/confirm-password.
     *
     * 0 = always require a fresh confirmation (every protected request).
     * 3 hours = matches Laravel Fortify's default.
     */
    public int $passwordConfirmationLifetime = 3 * HOUR;

    /**
     * --------------------------------------------------------------------
     * WebAuthn / Passkeys — availability
     * --------------------------------------------------------------------
     * Global availability flag. When false the feature does not exist:
     * Auth::routes() registers no WebAuthn routes and every endpoint 404s.
     * When true, users may opt in to enrolling a passkey. Obligatoriness
     * (enforcement) is configured independently with the mfaRequired policy.
     */
    public bool $webauthnEnabled = false;

    /**
     * --------------------------------------------------------------------
     * Relying Party identity
     * --------------------------------------------------------------------
     * The rpId is the domain credentials are bound to (origin binding /
     * anti-phishing). null => derived from the current request host.
     * The name is shown by the browser in the passkey prompt.
     */
    public ?string $webauthnRelyingPartyId = null;

    public string $webauthnRelyingPartyName = 'Daycry Auth';

    /**
     * --------------------------------------------------------------------
     * Allowed origins
     * --------------------------------------------------------------------
     * Origins accepted during ceremony verification. Empty => derived from
     * base_url(). Add extra subdomains / native-app origins here.
     *
     * @var list<string>
     */
    public array $webauthnAllowedOrigins = [];

    /**
     * --------------------------------------------------------------------
     * Ceremony parameters
     * --------------------------------------------------------------------
     * userVerification / residentKey: 'required' | 'preferred' | 'discouraged'.
     * Recommend 'required' for passwordless. attestation: 'none' | 'indirect'
     * | 'direct'. authenticatorAttachment: null (both) | 'platform' |
     * 'cross-platform'. Timeout in ms; challenge TTL in seconds (single-use).
     */
    public string $webauthnUserVerification = 'preferred';

    public string $webauthnResidentKey              = 'preferred';
    public string $webauthnAttestationConveyance    = 'none';
    public ?string $webauthnAuthenticatorAttachment = null;
    public int $webauthnTimeout                     = 60000;
    public int $webauthnChallengeTtl                = 120;

    /**
     * --------------------------------------------------------------------
     * Per-user credential cap
     * --------------------------------------------------------------------
     * Maximum number of active passkeys a single user may register.
     */
    public int $webauthnMaxCredentialsPerUser = 10;

    /**
     * Scheduled retention in days. Zero keeps all historical records.
     */
    public int $loginRetentionDays = 0;

    public int $auditRetentionDays = 0;

    /**
     * Rows per collection in a materialized export (1..5000); overflow is explicit.
     */
    public int $dataExportMaxRecords = 1000;

    /**
     * Mandatory MFA is opt-in; exemption groups take precedence.
     */
    public bool $mfaRequired = false;

    /**
     * @var list<string>
     */
    public array $mfaRequiredGroups = [];

    /**
     * @var list<string>
     */
    public array $mfaExemptGroups = [];

    /**
     * Enrollment grace in seconds, anchored to account creation or rollout.
     */
    public int $mfaGracePeriod = 0;

    public int $mfaEnforcementStartedAt = 0;

    /**
     * Browser capabilities are feature detected. Automatic creation is opt-in.
     */
    public bool $webauthnConditionalUi = true;

    public bool $webauthnAutoUpgrade = false;

    /**
     * ////////////////////////////////////////////////////////////////////
     * HMAC-SHA256 REQUEST SIGNING (authenticator alias `hmac`)
     * ////////////////////////////////////////////////////////////////////
     * See docs/21-hmac-authentication.md.
     */

    /**
     * Maximum clock skew, in seconds, between `X-Auth-Timestamp` and the
     * server clock. Nonces are remembered for twice this window.
     */
    public int $hmacTimestampTolerance = 300;

    /**
     * Largest request body (bytes) that is hashed for an HMAC signature;
     * bigger requests are refused.
     */
    public int $hmacMaxBodySize = 1_048_576;

    /**
     * ////////////////////////////////////////////////////////////////////
     * SMS TWO-FACTOR AUTHENTICATION
     * ////////////////////////////////////////////////////////////////////
     * NIST SP 800-63B treats SMS as a "restricted" authenticator (SIM swap,
     * number porting, interception): offer it as a fallback to TOTP or
     * passkeys. Requires an SMS transport bound to service('smsSender').
     * See docs/22-sms-2fa.md.
     */

    /**
     * Master switch. When false the phone routes are not registered, the
     * Sms2FA action never challenges and phones do not count as a factor.
     */
    public bool $smsTwoFactorEnabled = false;

    /**
     * Lifetime of a texted code, in seconds.
     */
    public int $smsCodeLifetime = 300;

    /**
     * Wrong guesses after which a code is voided.
     */
    public int $smsCodeMaxAttempts = 5;

    /**
     * Minimum seconds between two codes for the same challenge.
     */
    public int $smsResendThrottle = 60;

    /**
     * Maximum codes texted per challenge (login or enrolment) per hour —
     * limits SMS-pumping cost.
     */
    public int $smsMaxSendsPerHour = 5;

    /**
     * --------------------------------------------------------------------
     * CAPTCHA on public forms
     * --------------------------------------------------------------------
     * Off by default. When enabled, Auth::routes() attaches the `captcha`
     * filter to the POST of every form listed in `forms`, and the bundled
     * views render the provider widget (see docs/24-captcha.md).
     *
     * - enabled          Master switch.
     * - provider         'turnstile' | 'hcaptcha' | 'recaptcha_v2' | 'recaptcha_v3'.
     * - siteKey          Public key rendered in the widget.
     * - secretKey        Server-side secret, never rendered. Keep it out of
     *                    source control: `authSecurity.captcha.secretKey` in .env.
     * - minScore         reCAPTCHA v3 only: minimum accepted score (0.0-1.0).
     * - forms            Subset of 'login', 'register', 'magic-link', 'password-reset'.
     * - timeout          Seconds for the siteverify call (connect and response).
     * - failOpen         true accepts the submission when the provider cannot be
     *                    reached. Default false: outages reject (fail closed).
     * - expectedHostname null, or a hostname (or list of hostnames) the token
     *                    must have been solved on.
     * - verifyUrl        null = provider default; set it to go through a proxy.
     *
     * @var array<string, mixed>
     */
    public array $captcha = [
        'enabled'          => false,
        'provider'         => 'turnstile',
        'siteKey'          => '',
        'secretKey'        => '',
        'minScore'         => 0.5,
        'forms'            => ['login', 'register', 'magic-link', 'password-reset'],
        'timeout'          => 3.0,
        'failOpen'         => false,
        'expectedHostname' => null,
        'verifyUrl'        => null,
    ];

    /**
     * --------------------------------------------------------------------
     * Tamper-evident audit log (docs/27-audit-integrity.md)
     * --------------------------------------------------------------------
     * When true, every audit row stores `entry_hash = HMAC-SHA256(key,
     * prev_hash || canonical JSON of its immutable columns)`, with the key
     * derived (HKDF-SHA256) from the application encryption key. Appends are
     * serialized through the `auth_audit_chain` head row and
     * `php spark auth:audit verify` reports the first broken link.
     * Rotating `Encryption::$key` keeps old rows verifiable only while the old
     * key is listed in `Encryption::$previousKeys`.
     */
    public bool $auditHashChain = false;

    /**
     * --------------------------------------------------------------------
     * Token introspection, RFC 7662 (docs/29-token-introspection.md)
     * --------------------------------------------------------------------
     * enabled: registers `POST auth/introspect` (route group `introspection`).
     * clients: client id => lowercase hex SHA-256 of the client secret, used
     *          with HTTP Basic. An access token holding the scope below may
     *          introspect too.
     * scope:   access-token scope that authorizes a caller.
     *
     * @var array{enabled: bool, clients: array<string, string>, scope: string}
     */
    public array $introspection = [
        'enabled' => false,
        'clients' => [],
        'scope'   => 'tokens.introspect',
    ];

    /**
     * --------------------------------------------------------------------
     * Administrator impersonation ("login as")
     * --------------------------------------------------------------------
     * Off by default. See docs/26-impersonation.md.
     *
     * - enabled                   Master switch (the stop route is only registered when true).
     * - permission                RBAC permission an administrator needs.
     * - protectedGroups           Members of these groups can never be impersonated
     *                             (nor can holders of `permission`).
     * - maxDuration               Seconds before the impersonation ends automatically (min. 60).
     * - requireRecentConfirmation Require a step-up proof (auth/confirm-password) bound to the
     *                             administrator within $passwordConfirmationLifetime.
     *
     * @var array<string, mixed>
     */
    public array $impersonation = [
        'enabled'                   => false,
        'permission'                => 'users.impersonate',
        'protectedGroups'           => ['superadmin'],
        'maxDuration'               => 3600,
        'requireRecentConfirmation' => true,
    ];

    /**
     * --------------------------------------------------------------------
     * DPoP sender-constrained JWTs, RFC 9449 (docs/30-dpop.md)
     * --------------------------------------------------------------------
     * enabled:       accept DPoP proofs at `auth/jwt/login|refresh` and bind
     *                the issued tokens to the proof key (`cnf.jkt`).
     * required:      refuse token issuance without a proof and refuse unbound
     *                JWT access tokens.
     * algorithms:    proof signature algorithms accepted (asymmetric only).
     * proofLifetime: seconds a proof `iat` may deviate from the server clock;
     *                also the `jti` replay-cache window.
     * nonce:         require a server-issued `DPoP-Nonce` in every proof.
     *
     * @var array{enabled: bool, required: bool, algorithms: list<string>, proofLifetime: int, nonce: bool}
     */
    public array $dpop = [
        'enabled'       => false,
        'required'      => false,
        'algorithms'    => ['ES256', 'RS256'],
        'proofLifetime' => 300,
        'nonce'         => false,
    ];
}
