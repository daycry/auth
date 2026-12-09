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

namespace Tests\Language;

use CodeIgniter\CLI\CLI;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * This abstract test class does the heavy testing of the sufficiency
 * and precision of provided per-locale translations.
 *
 * New tests for new locales should extend this class and marked as "final".
 *
 * @internal
 */
abstract class AbstractTranslationTestCase extends TestCase
{
    /**
     * Relative path to the main language folder in main repository.
     *
     * @var string
     */
    private const MAIN_LANGUAGE_REPO = '/src/Language/en/';

    /**
     * Relative path to the language folder.
     *
     * @var string
     */
    private const LANGUAGE_DIR = '/src/Language/';

    /**
     * Collection of all locale codes mapped from the
     * individual locale translation test case.
     *
     * @var array<string, string>
     */
    public static array $locales = [
        ArabicTranslationTest::class    => 'ar',
        BulgarianTranslationTest::class => 'bg',
        //        BosnianTranslationTest::class            => 'bs',
        //        CzechTranslationTest::class              => 'cs',
        GermanTranslationTest::class  => 'de',
        SpanishTranslationTest::class => 'es',
        FarsiTranslationTest::class   => 'fa',
        FrenchTranslationTest::class  => 'fr',
        //        HungarianTranslationTest::class          => 'hu',
        IndonesianTranslationTest::class => 'id',
        ItalianTranslationTest::class    => 'it',
        JapaneseTranslationTest::class   => 'ja',
        //        KoreanTranslationTest::class             => 'ko',
        LithuanianTranslationTest::class => 'lt',
        //        LatvianTranslationTest::class            => 'lv',
        //        MalayalamTranslationTest::class          => 'ml',
        //        DutchTranslationTest::class              => 'nl',
        //        NorwegianTranslationTest::class          => 'no',
        //        PolishTranslationTest::class             => 'pl',
        PortugueseTranslationTest::class => 'pt',
        BrazilianTranslationTest::class  => 'pt-BR',
        RussianTranslationTest::class    => 'ru',
        //        SinhalaTranslationTest::class            => 'si',
        SlovakTranslationTest::class  => 'sk',
        SerbianTranslationTest::class => 'sr',
        SwedishTranslationTest::class => 'sv-SE',
        //        ThaiTranslationTest::class               => 'th',
        TurkishTranslationTest::class   => 'tr',
        UkrainianTranslationTest::class => 'uk',
        //        VietnameseTranslationTest::class         => 'vi',
        //        SimplifiedChineseTranslationTest::class  => 'zh-CN',
        //        TraditionalChineseTranslationTest::class => 'zh-TW',
    ];

    /**
     * A list of language keys that do not differ from
     * the untranslated string even if translated correctly.
     *
     * This array will be filled in each locale's test
     * class and the contained values will be skipped in
     * testAllIncludedLanguageKeysAreTranslated.
     *
     * @var         list<string>
     * @phpstan-var list<string>
     */
    protected array $excludedLocaleKeyTranslations = [];

    // -------------------------------------------------------------------------
    // TESTS
    // -------------------------------------------------------------------------

    /**
     * This tests that all language files configured in the main CI4 repository
     * have a corresponding language file in the current locale.
     */
    #[DataProvider('localesProvider')]
    final public function testAllConfiguredLanguageFilesAreTranslated(string $locale): void
    {
        $filesNotTranslated = array_diff(
            $this->expectedSets(),
            $this->foundSets($locale),
        );

        sort($filesNotTranslated);
        $count = count($filesNotTranslated);

        $this->assertSame([], $filesNotTranslated, sprintf(
            'Failed asserting that language %s "%s" in the main repository %s translated in "%s" locale.',
            $count > 1 ? 'files' : 'file',
            implode('", "', $filesNotTranslated),
            $count > 1 ? 'are' : 'is',
            $locale,
        ));
    }

    /**
     * This tests that all translated language files in the current locale have a
     * corresponding language file in the main CI4 repository.
     */
    #[DataProvider('localesProvider')]
    final public function testAllTranslatedLanguageFilesAreConfigured(string $locale): void
    {
        $filesNotConfigured = array_diff(
            $this->foundSets($locale),
            $this->expectedSets(),
        );

        sort($filesNotConfigured);
        $count = count($filesNotConfigured);

        $this->assertSame([], $filesNotConfigured, sprintf(
            'Failed asserting that translated language %s "%s" in "%s" locale %s configured in the main repository.',
            $count > 1 ? 'files' : 'file',
            implode('", "', $filesNotConfigured),
            $locale,
            $count > 1 ? 'are' : 'is',
        ));
    }

    /**
     * This tests that all language keys defined by a language file in the main CI4
     * repository have corresponding keys in the current locale.
     */
    #[DataProvider('localesProvider')]
    final public function testAllConfiguredLanguageKeysAreIncluded(string $locale): void
    {
        $keysNotIncluded = [];

        foreach ($this->foundSets($locale) as $file) {
            $missing = array_diff_key(
                $this->loadFile($file),
                $this->loadFile($file, $locale),
            );

            foreach (array_keys($missing) as $key) {
                $keysNotIncluded[] = substr($file, 0, -4) . '.' . $key;
            }
        }

        sort($keysNotIncluded);
        $count = count($keysNotIncluded);

        $this->assertSame([], $keysNotIncluded, sprintf(
            'Failed asserting that the language %s "%s" in the main repository %s included for translation in "%s" locale.',
            $count > 1 ? 'keys' : 'key',
            implode('", "', $keysNotIncluded),
            $count > 1 ? 'are' : 'is',
            $locale,
        ));
    }

    /**
     * This tests that all included language keys in a language file for the current
     * locale have corresponding keys in the main CI4 repository.
     */
    #[DataProvider('localesProvider')]
    final public function testAllIncludedLanguageKeysAreConfigured(string $locale): void
    {
        $keysNotConfigured = [];

        foreach ($this->foundSets($locale) as $file) {
            $extra = array_diff_key(
                $this->loadFile($file, $locale),
                $this->loadFile($file),
            );

            foreach (array_keys($extra) as $key) {
                $keysNotConfigured[] = substr($file, 0, -4) . '.' . $key;
            }
        }

        sort($keysNotConfigured);
        $count = count($keysNotConfigured);

        $this->assertSame([], $keysNotConfigured, sprintf(
            'Failed asserting that the translated language %s "%s" in "%s" locale %s configured in the main repository.',
            $count > 1 ? 'keys' : 'key',
            implode('", "', $keysNotConfigured),
            $locale,
            $count > 1 ? 'are' : 'is',
        ));
    }

    /**
     * This tests that all included language keys in a language file for the current
     * locale that have corresponding keys in the main CI4 repository are really translated
     * and do not only copy the main repository's value.
     */
    #[DataProvider('localesProvider')]
    final public function testAllIncludedLanguageKeysAreTranslated(string $locale): void
    {
        // These keys are usually not translated because they contain either
        // universal abbreviations or simply combine parameters with signs,
        // or are newly added and pending translation by the community.
        static $excludedKeyTranslations = [
            // Authentication messages awaiting community translations
            'Auth.invalidLibraryImplementation',
            'Auth.invalidParamsForMethod',
            'Auth.passwordConfirmRequired',
            'Auth.passwordExpired',
            'Auth.passwordHistoryReuse',
            'Auth.textRestApiKeyTimeLimit',
            'Auth.textRestIpAddressTimeLimit',
            'Auth.unsetPasswordLength',
            'Auth.dataExportTooLarge',
            'Auth.mfaEnrollmentRequired',
            'Auth.mfaVerificationRequired',
            'Auth.mfaLastFactorRequired',
            'Auth.recoveryCodesRegenerate',
            'Auth.recoveryCodesRegenerateDescription',
            'Auth.recoveryCodesUnavailable',
            'Auth.recoveryCode',
            'Auth.stepUpTitle',
            'Auth.stepUpDescription',
            'Auth.stepUpPasskey',
            'Auth.stepUpTotp',
            'Auth.stepUpInvalid',
            'Auth.exportAccountData',

            // TOTP 2FA — newly added, pending community translation
            'Auth.totpTitle',
            'Auth.totpEnterCode',
            'Auth.invalidTotpToken',
            'Auth.needTotp',
            'Auth.totpNotConfigured',
            'Auth.totpSetupTitle',
            'Auth.totpSetupIntro',
            'Auth.totpQrAlt',
            'Auth.totpManualKey',
            'Auth.totpSetupConfirmIntro',
            'Auth.totpSetupActivate',
            'Auth.totpSetupSuccess',
            'Auth.totpSetupSuccessDetail',
            'Auth.totpSetupContinue',
            'Auth.totpSetupInvalidCode',
            // OAuth — newly added, pending community translation
            'Auth.unknownOauthProvider',
            'Auth.invalidOauthState',
            'Auth.emailNotFoundInOauth',
            'Auth.oauthEmailUnverified',
            'Auth.oauthAlreadyLinked',
            // Password Reset — newly added, pending community translation
            'Auth.passwordResetTitle',
            'Auth.passwordResetIntro',
            'Auth.passwordResetSent',
            'Auth.passwordResetSubject',
            'Auth.passwordResetEmailBody',
            'Auth.passwordResetButton',
            'Auth.passwordResetFormTitle',
            'Auth.passwordResetFormIntro',
            'Auth.passwordResetSuccess',
            'Auth.passwordResetTokenInvalid',
            'Auth.passwordResetTokenExpired',
            'Auth.passwordResetNewPassword',
            'Auth.passwordResetConfirm',
            'Auth.passwordResetSubmit',
            // Force Password Reset — newly added, pending community translation
            'Auth.forceResetTitle',
            'Auth.forceResetIntro',
            'Auth.forceResetSuccess',
            'Auth.forceResetCurrentLabel',
            'Auth.forceResetNewLabel',
            'Auth.forceResetConfirmLabel',
            'Auth.forceResetSubmit',
            'Auth.invalidCurrentPassword',
            // Per-user lockout — newly added, pending community translation
            'Auth.userLockedOut',
            'Auth.userUnlocked',
            // Self-service password change — newly added, pending community translation
            'Auth.changePasswordTitle',
            'Auth.changePasswordSuccess',
            'Auth.changePasswordCurrent',
            'Auth.changePasswordNew',
            'Auth.changePasswordConfirm',
            'Auth.changePasswordSubmit',
            // Email change — newly added, pending community translation
            'Auth.changeEmailTitle',
            'Auth.changeEmailIntro',
            'Auth.changeEmailSent',
            'Auth.changeEmailSubject',
            'Auth.changeEmailMailBody',
            'Auth.changeEmailButton',
            'Auth.changeEmailSuccess',
            'Auth.changeEmailTokenInvalid',
            'Auth.changeEmailTokenExpired',
            'Auth.changeEmailLabel',
            'Auth.changeEmailSubmit',
            'Auth.changeEmailAlreadyUsed',
            // OAuth unlinking — newly added, pending community translation
            'Auth.unlinkOauthSuccess',
            'Auth.unlinkOauthNotFound',
            'Auth.unlinkOauthLastMethod',
            // New device notification — newly added, pending community translation
            'Auth.newDeviceSubject',
            'Auth.newDeviceMailBody',
            'Auth.newDeviceIp',
            'Auth.newDeviceDevice',
            'Auth.newDeviceTime',
            'Auth.newDeviceNotYou',
            // JWT refresh — newly added, pending community translation
            'Auth.invalidRefreshToken',
            'Auth.refreshTokenRevoked',
            'Auth.revokedToken',
            // WebAuthn / Passkeys — newly added, pending community translation
            'Auth.notLoggedIn',
            'Auth.needWebauthn',
            'Auth.webauthnMaxCredentials',
            'Auth.webauthnChallengeExpired',
            'Auth.webauthnVerificationFailed',
            'Auth.webauthnDisabled',
            'Auth.webauthnSetupTitle',
            'Auth.webauthnUnnamed',
            'Auth.webauthnDelete',
            'Auth.webauthnNamePlaceholder',
            'Auth.webauthnAdd',
            'Auth.webauthnRegistered',
            'Auth.webauthnDuplicate',
            'Auth.webauthn2faTitle',
            'Auth.webauthn2faPrompt',
            'Auth.webauthn2faStart',
            // Magic Code (passwordless email OTP) — newly added, pending translation
            'Auth.magicCodeSubject',
            'Auth.magicCodeEmailIntro',
            'Auth.magicCodeEmailOutro',
            'Auth.magicCodeTitle',
            'Auth.magicCodePrompt',
            'Auth.magicCodeSubmit',
            'Auth.magicCodeResend',
            'Auth.magicCodeInvalid',
            'Auth.magicLinkSendLink',
            'Auth.magicLinkSendCode',
            // Self-service account management + security notices — newly added, pending translation
            'Auth.changePasswordCurrentInvalid',
            'Auth.changePasswordMismatch',
            'Auth.changePasswordNeedsEmail',
            'Auth.setPasswordTitle',
            'Auth.setPasswordIntro',
            'Auth.setPasswordSubmit',
            'Auth.setPasswordSuccess',
            'Auth.reauthRequired',
            'Auth.changeEmailUnchanged',
            'Auth.changeEmailConfirmTitle',
            'Auth.changeEmailConfirmIntro',
            'Auth.deleteAccountTitle',
            'Auth.deleteAccountIntro',
            'Auth.deleteAccountSubmit',
            'Auth.deleteAccountSuccess',
            'Auth.deleteAccountEmailSent',
            'Auth.deleteAccountNeedsEmail',
            'Auth.deleteAccountSubject',
            'Auth.deleteAccountMailBody',
            'Auth.deleteAccountButton',
            'Auth.deleteAccountConfirmTitle',
            'Auth.deleteAccountConfirmIntro',
            'Auth.deleteAccountTokenInvalid',
            'Auth.deleteAccountTokenExpired',
            'Auth.securityNoticeGreeting',
            'Auth.securityNoticeAdvice',
            'Auth.securityNoticeFooter',
            'Auth.securityPasswordChangedSubject',
            'Auth.securityPasswordChangedHeading',
            'Auth.securityPasswordChangedBody',
            'Auth.securityEmailChangeRequestedSubject',
            'Auth.securityEmailChangeRequestedHeading',
            'Auth.securityEmailChangeRequestedBody',
            'Auth.securityEmailChangedSubject',
            'Auth.securityEmailChangedHeading',
            'Auth.securityEmailChangedBody',
            'Auth.securityAccountDeletedSubject',
            'Auth.securityAccountDeletedHeading',
            'Auth.securityAccountDeletedBody',
            'Auth.securityTotpDisabledSubject',
            'Auth.securityTotpDisabledHeading',
            'Auth.securityTotpDisabledBody',
            'Auth.securitySuspiciousLoginSubject',
            'Auth.suspiciousLoginSubject',
            'Auth.suspiciousLoginHeading',
            'Auth.suspiciousLoginGreeting',
            'Auth.suspiciousLoginBody',
            'Auth.suspiciousLoginWhen',
            'Auth.suspiciousLoginIp',
            'Auth.suspiciousLoginAgent',
            'Auth.suspiciousLoginFlags',
            'Auth.suspiciousLoginAdvice',
            'Auth.suspiciousLoginFooter',
            'Auth.changeEmailInvalid',
            'Auth.deleteAccountFailed',
            // AuthFactors (single-factor passwords, trusted devices, HMAC, SMS 2FA, LDAP) — pending translation
            'AuthFactors.errorPasswordLengthSingleFactor',
            'AuthFactors.trustThisDevice',
            'AuthFactors.hmacInvalidSignature',
            'AuthFactors.smsTitle',
            'AuthFactors.smsNeedCode',
            'AuthFactors.smsSendPrompt',
            'AuthFactors.smsSendCode',
            'AuthFactors.smsEnterCode',
            'AuthFactors.smsResend',
            'AuthFactors.smsCodeMessage',
            'AuthFactors.smsCodeSent',
            'AuthFactors.smsInvalidCode',
            'AuthFactors.smsInvalidPhone',
            'AuthFactors.smsSendFailed',
            'AuthFactors.smsResendTooSoon',
            'AuthFactors.smsTooManyCodes',
            'AuthFactors.smsNoPendingPhone',
            'AuthFactors.smsNotEnrolled',
            'AuthFactors.smsPhoneTitle',
            'AuthFactors.smsRestrictedNotice',
            'AuthFactors.smsPhoneCurrent',
            'AuthFactors.smsPhoneNone',
            'AuthFactors.smsPhoneLabel',
            'AuthFactors.smsPhoneAdd',
            'AuthFactors.smsPhoneReplace',
            'AuthFactors.smsPhoneRemove',
            'AuthFactors.smsPhoneVerified',
            'AuthFactors.smsPhoneRemoved',
            'AuthFactors.ldapPasswordManaged',
            // AuthCompliance (CAPTCHA, consent, impersonation) — newly added, pending community translation
            'AuthCompliance.captchaRequired',
            'AuthCompliance.captchaFailed',
            'AuthCompliance.captchaUnavailable',
            'AuthCompliance.captchaNoScript',
            'AuthCompliance.consentLegend',
            'AuthCompliance.consentAccept',
            'AuthCompliance.consentRead',
            'AuthCompliance.consentOptional',
            'AuthCompliance.consentRequired',
            'AuthCompliance.consentTitle',
            'AuthCompliance.consentIntro',
            'AuthCompliance.consentPending',
            'AuthCompliance.consentStillPending',
            'AuthCompliance.consentVersion',
            'AuthCompliance.consentRequiredNote',
            'AuthCompliance.consentSubmit',
            'AuthCompliance.consentSaved',
            'AuthCompliance.featureDisabled',
            'AuthCompliance.impersonationDisabled',
            'AuthCompliance.impersonationNotAuthenticated',
            'AuthCompliance.impersonationForbidden',
            'AuthCompliance.impersonationSelf',
            'AuthCompliance.impersonationTargetBanned',
            'AuthCompliance.impersonationTargetProtected',
            'AuthCompliance.impersonationNested',
            'AuthCompliance.impersonationNotInteractive',
            'AuthCompliance.impersonationConfirmationRequired',
            'AuthCompliance.impersonationStarted',
            'AuthCompliance.impersonationStopped',
            'AuthCompliance.impersonationNotActive',
            'AuthCompliance.impersonationActionRefused',
            'AuthCompliance.impersonationBanner',
            'AuthCompliance.impersonationStop',
            // end AuthCompliance
            // Organizations, enterprise SSO and SCIM (AuthOrganizations) - pending translation
            'AuthOrganizations.disabled',
            'AuthOrganizations.notFound',
            'AuthOrganizations.forbidden',
            'AuthOrganizations.lastOwner',
            'AuthOrganizations.ownerRequired',
            'AuthOrganizations.unknownRole',
            'AuthOrganizations.alreadyMember',
            'AuthOrganizations.memberNotFound',
            'AuthOrganizations.slugTaken',
            'AuthOrganizations.invalidInput',
            'AuthOrganizations.creationDisabled',
            'AuthOrganizations.limitReached',
            'AuthOrganizations.invitationLimit',
            'AuthOrganizations.invitationInvalid',
            'AuthOrganizations.invitationEmailMismatch',
            'AuthOrganizations.invitationAccepted',
            'AuthOrganizations.invitationSendFailed',
            'AuthOrganizations.invitationSubject',
            'AuthOrganizations.invitationBody',
            'AuthOrganizations.invitationSomeone',
            'AuthOrganizations.invitationButton',
            'AuthOrganizations.invitationExpires',
            'AuthOrganizations.invitationIgnore',
            'AuthOrganizations.ssoTitle',
            'AuthOrganizations.ssoIntro',
            'AuthOrganizations.ssoContinue',
            'AuthOrganizations.ssoUnavailable',
            'AuthOrganizations.ssoFailed',
            'AuthOrganizations.ssoRequired',
            'AuthOrganizations.ssoNotProvisioned',
            'AuthOrganizations.ssoSuspended',
            'AuthOrganizations.ssoSamlUnavailable',
            // OpenID Connect provider (AuthIdentityProvider) — newly added, pending community translation
            'AuthIdentityProvider.errorTitle',
            'AuthIdentityProvider.unknownClient',
            'AuthIdentityProvider.invalidRedirectUri',
            'AuthIdentityProvider.invalidRequest',
            'AuthIdentityProvider.requestExpired',
            'AuthIdentityProvider.serverError',
            'AuthIdentityProvider.invalidLogoutRequest',
            'AuthIdentityProvider.consentTitle',
            'AuthIdentityProvider.consentIntro',
            'AuthIdentityProvider.consentSignedInAs',
            'AuthIdentityProvider.consentScopesIntro',
            'AuthIdentityProvider.scopeOpenid',
            'AuthIdentityProvider.scopeProfile',
            'AuthIdentityProvider.scopeEmail',
            'AuthIdentityProvider.scopeOfflineAccess',
            'AuthIdentityProvider.scopeCustom',
            'AuthIdentityProvider.consentAllow',
            'AuthIdentityProvider.consentDeny',
            'AuthIdentityProvider.logoutTitle',
            'AuthIdentityProvider.logoutConfirm',
            'AuthIdentityProvider.logoutConfirmClient',
            'AuthIdentityProvider.logoutSubmit',
            'AuthIdentityProvider.logoutCancel',
            'AuthIdentityProvider.logoutDone',
            'AuthIdentityProvider.appsTitle',
            'AuthIdentityProvider.appsIntro',
            'AuthIdentityProvider.appsEmpty',
            'AuthIdentityProvider.appsGranted',
            'AuthIdentityProvider.appsScopes',
            'AuthIdentityProvider.appsRevoke',
            'AuthIdentityProvider.appRevoked',
            'AuthIdentityProvider.appNotFound',
        ];

        $excludedKeys  = array_unique(array_merge($excludedKeyTranslations, $this->excludedLocaleKeyTranslations));
        $availableSets = array_intersect($this->expectedSets(), $this->foundSets($locale));

        $keysNotTranslated = [];

        foreach ($availableSets as $file) {
            $originalStrings = $this->loadFile($file);

            foreach ($this->loadFile($file, $locale) as $key => $translation) {
                $keyName = substr($file, 0, -4) . '.' . $key;

                if (in_array($keyName, $excludedKeys, true)) {
                    continue;
                }

                if ((array_key_exists($key, $originalStrings) && $originalStrings[$key] === $translation) || $translation === '') {
                    $keysNotTranslated[] = $keyName;
                }
            }
        }

        sort($keysNotTranslated);
        $count = count($keysNotTranslated);

        $this->assertSame([], $keysNotTranslated, sprintf(
            'Failed asserting that the translated language %s "%s" in "%s" locale %s from the original keys in the main repository.',
            $count > 1 ? 'keys' : 'key',
            implode('", "', $keysNotTranslated),
            $locale,
            $count > 1 ? 'differ' : 'differs',
        ));
    }

    /**
     * This tests that the order of all language keys defined by a translation language file
     * resembles the order in the main CI4 repository.
     */
    #[DataProvider('localesProvider')]
    final public function testAllConfiguredLanguageKeysAreInOrder(string $locale): void
    {
        $diffs = [];

        foreach ($this->foundSets($locale) as $file) {
            $original   = $this->loadFile($file);
            $translated = $this->loadFile($file, $locale);

            // No need to check the order if the number is already different
            // This is handled by the other tests
            if (count($original) === count($translated)) {
                $trans = array_keys($translated);

                foreach (array_keys($original) as $index => $expectedKey) {
                    $actualKey = $trans[$index] ?? null;

                    if ($actualKey !== null && $expectedKey !== $actualKey) {
                        $diffs[] = sprintf(
                            "\n%s:\n%s\n%s",
                            $file,
                            CLI::color("-'{$expectedKey}' => '{$original[$expectedKey]}';", 'red'),
                            CLI::color("+'{$actualKey}' => '{$translated[$actualKey]}';", 'green'),
                        );
                        break;
                    }
                }
            }
        }

        $this->assertSame([], $diffs, sprintf(
            "Failed asserting that the translated language keys in \"%s\" locale are ordered correctly.\n%s\n%s",
            $locale,
            CLI::color('--- Original', 'red') . "\n" . CLI::color('+++ Translated', 'green'),
            implode("\n", $diffs),
        ));
    }

    /**
     * @see https://codeigniter4.github.io/CodeIgniter4/outgoing/localization.html#replacing-parameters
     */
    #[DataProvider('localesProvider')]
    final public function testAllLocalizationParametersAreNotTranslated(string $locale): void
    {
        $diffs = [];

        foreach ($this->foundSets($locale) as $file) {
            $original   = $this->loadFile($file);
            $translated = $this->loadFile($file, $locale);

            foreach ($original as $key => $translation) {
                if (! array_key_exists($key, $translated)) {
                    continue;
                }

                preg_match_all('/(\{[^\}]+\})/', $translation, $matches);
                array_shift($matches);

                if ($matches === []) {
                    unset($matches);

                    continue;
                }

                foreach ($matches as $match) {
                    foreach ($match as $parameter) {
                        if (! str_contains($translated[$key], $parameter)) {
                            $id = sprintf('%s.%s', substr($file, 0, -4), $key);

                            $diffs[$id] ??= [];

                            $diffs[$id][] = $parameter;
                        }
                    }
                }

                unset($matches);
            }
        }

        ksort($diffs);

        $this->assertSame([], $diffs, sprintf(
            "Failed asserting that parameters of translation keys are not translated:\n%s",
            implode("\n", array_map(
                static fn (string $key, array $values): string => sprintf('  * %s => %s', $key, implode(', ', $values)),
                array_keys($diffs),
                array_values($diffs),
            )),
        ));
    }

    #[DataProvider('localesProvider')]
    final public function testLocaleHasCorrespondingTestCaseFile(string $locale): void
    {
        $class = array_flip(self::$locales)[$locale];

        $this->assertTrue(class_exists($class, false), sprintf(
            'Failed asserting that test class "%s" is existing.',
            $class,
        ));
    }

    /**
     * @return list<list<string>>
     */
    final public static function localesProvider(): iterable
    {
        $locale = self::$locales[static::class] ?? null;

        if (null === $locale) {
            static::fail('The locale code should be defined in the $locales property.');
        }

        return [$locale => [$locale]];
    }

    // -------------------------------------------------------------------------
    // UTILITIES
    // -------------------------------------------------------------------------

    /**
     * Get all the ISO 639-1 and 639-2 locale codes.
     *
     * @return array<string, list<string>>
     */
    final public function translationKeys(): array
    {
        helper('filesystem');

        $sets = [];
        $dirs = directory_map(getcwd() . '/Language', 1);

        foreach ($dirs as $dir) {
            $dir        = trim((string) $dir, '\\/');
            $sets[$dir] = [$dir];
        }

        return $sets;
    }

    /**
     * @return array<string, string>
     */
    final public function expectedSets(): array
    {
        static $expected;

        $expected ??= $this->translationSets();

        return $expected;
    }

    /**
     * @return array<string, string>
     */
    final public function foundSets(string $locale): array
    {
        return $this->translationSets($locale);
    }

    /**
     * Loads the language keys and translation equivalents.
     *
     * @return array<string, string>
     */
    final public function loadFile(string $file, ?string $locale = null): array
    {
        $folder = $locale
            ? getcwd() . self::LANGUAGE_DIR . "{$locale}/"
            : getcwd() . self::MAIN_LANGUAGE_REPO;

        $file = $folder . $file;

        return require $file;
    }

    /**
     * Gets the set of language files for each location.
     *
     * @return array<string, string>
     */
    private function translationSets(?string $locale = null): array
    {
        helper('filesystem');

        $location = $locale
            ? getcwd() . self::LANGUAGE_DIR . "{$locale}/"
            : getcwd() . self::MAIN_LANGUAGE_REPO;

        $sets  = [];
        $files = directory_map($location, 1);

        foreach ($files as $file) {
            $sets[$file] = $file;
        }

        return $sets;
    }
}
