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

return [
    // Authentication and configuration messages
    'invalidLibraryImplementation' => 'The authentication library configuration is invalid.',
    'invalidParamsForMethod'       => 'Invalid value for the {param} parameter.',
    'passwordConfirmRequired'      => 'Please confirm your identity to continue.',
    'passwordExpired'              => 'Your password has expired. Please change it to continue.',
    'passwordHistoryReuse'         => 'Choose a password you have not used recently.',
    'textRestApiKeyTimeLimit'      => 'Too many requests for this API key. Try again later.',
    'textRestIpAddressTimeLimit'   => 'Too many requests from this IP address. Try again later.',
    'unsetPasswordLength'          => 'The minimum password length is not configured.',

    // Exceptions
    'unknownAuthenticator'  => '{0} geçerli bir kimlik doğrulayıcı değil.',
    'unknownUserProvider'   => 'Kullanılacak Kullanıcı Sağlayıcı belirlenemiyor.',
    'invalidUser'           => 'Belirtilen kullanıcı bulunamadı.',
    'bannedUser'            => 'Bu hesap yasaklandı. Şu anda giriş yapamazsınız.',
    'logOutBannedUser'      => 'Bu hesap yasaklandığından dolayı oturumunuz kapatıldı.',
    'badAttempt'            => 'Oturumunuz açılamıyor. Lütfen kimlik bilgilerinizi kontrol edin.',
    'noPassword'            => 'Parola olmadan bir kullanıcı doğrulanamaz.',
    'invalidPassword'       => 'Oturumunuz açılamıyor. Lütfen şifrenizi kontrol edin.',
    'noToken'               => 'Her istediğin başlığında {0} bearer anahtar belirteci olmalıdır.',
    'badToken'              => 'Erişim anahtarı geçersiz.',
    'oldToken'              => 'Erişim anahtarının süresi doldu.',
    'noUserEntity'          => 'Parola doğrulaması için Kullanıcı Varlığı sağlanmalıdır.',
    'invalidEmail'          => 'E-posta adresinin kayıtlı e-posta ile eşleştiği doğrulanamıyor.',
    'unableSendEmailToUser' => 'Üzgünüz, e-posta gönderilirken bir sorun oluştu. "{0}" adresine e-posta gönderemedik.',
    'throttled'             => 'Bu IP adresinden çok fazla istek yapıldı. {0} saniye sonra tekrar deneyebilirsiniz.',
    'notEnoughPrivilege'    => 'İstediğiniz işlemi gerçekleştirmek için gerekli izne sahip değilsiniz.',
    // JWT Exceptions
    'invalidJWT'     => 'Token geçersiz.',
    'expiredJWT'     => 'Tokenin süresi dolmuş.',
    'beforeValidJWT' => 'Token henüz geçerli değil.',

    // WebAuthn / Passkeys
    'webauthnMaxCredentials'     => 'You have reached the maximum number of registered passkeys.',
    'webauthnChallengeExpired'   => 'The passkey challenge has expired. Please try again.',
    'webauthnVerificationFailed' => 'Passkey verification failed.',
    'webauthnDisabled'           => 'Passkey sign-in is not available.',
    'notLoggedIn'                => 'You must be logged in to do that.',
    'needWebauthn'               => 'Please verify with your passkey.',
    'webauthnSetupTitle'         => 'Passkeys',
    'webauthnUnnamed'            => 'Unnamed passkey',
    'webauthnDelete'             => 'Remove',
    'webauthnNamePlaceholder'    => 'Name this passkey (e.g. My laptop)',
    'webauthnAdd'                => 'Add passkey',
    'webauthnRegistered'         => 'Passkey registered.',
    'webauthnDuplicate'          => 'That passkey is already registered.',
    'webauthn2faTitle'           => 'Two-factor verification',
    'webauthn2faPrompt'          => 'Verify your identity with your passkey.',
    'webauthn2faStart'           => 'Use passkey',
    // Magic Code (passwordless email OTP)
    'magicCodeSubject'    => 'Your login code',
    'magicCodeEmailIntro' => 'Use this code to sign in. It expires shortly and can be used once.',
    'magicCodeEmailOutro' => 'If you did not request this, you can ignore this email.',
    'magicCodeTitle'      => 'Enter your login code',
    'magicCodePrompt'     => 'We sent a 6-digit code to your email. Enter it below to sign in.',
    'magicCodeSubmit'     => 'Sign in',
    'magicCodeResend'     => 'Resend code',
    'magicCodeInvalid'    => 'That code is invalid or has expired.',
    'magicLinkSendLink'   => 'Email me a sign-in link',
    'magicLinkSendCode'   => 'Email me a sign-in code',

    'email'           => 'E-posta Adresi',
    'username'        => 'Kullanıcı Adı',
    'password'        => 'Şifre',
    'passwordConfirm' => 'Şifre (tekrar)',
    'haveAccount'     => 'Zaten hesabınız var mı?',
    'token'           => '(To be translated) Token',

    // Buttons
    'confirm' => 'Onayla',
    'send'    => 'Gönder',

    // Registration
    'register'         => 'Kayıt Ol',
    'registerDisabled' => 'Kayıt işlemine şu anda izin verilmiyor.',
    'registerSuccess'  => 'Aramıza Hoşgeldiniz!',

    // Login
    'login'              => 'Giriş',
    'needAccount'        => 'Bir hesaba mı ihtiyacınız var?',
    'rememberMe'         => 'Beni hatırla?',
    'forgotPassword'     => 'Şifrenizi mı unuttunuz?',
    'useMagicLink'       => 'Giriş Bağlantısı Kullanın',
    'magicLinkSubject'   => 'Giriş Bağlantınız',
    'magicTokenNotFound' => 'Bağlantı doğrulanamıyor.',
    'magicLinkExpired'   => 'Üzgünüm, bağlantının süresi doldu.',
    'checkYourEmail'     => 'E-postanı kontrol et!',
    'magicLinkDetails'   => 'Az önce size içinde bir Giriş bağlantısı olan bir e-posta gönderdik. Bağlantı {0} dakika için geçerlidir.',
    'magicLinkDisabled'  => '(To be translated) Use of MagicLink is currently not allowed.',
    'successLogout'      => 'Başarıyla çıkış yaptınız.',
    'backToLogin'        => 'Girişe Geri Dön',

    // Passwords
    'errorPasswordLength'       => 'Şifre en az {0, number} karakter uzunluğunda olmalıdır.',
    'suggestPasswordLength'     => 'En fazla 255 karakter uzunluğundaki geçiş ifadeleri, hatırlaması kolay, daha güvenli şifreler oluşturur.',
    'errorPasswordCommon'       => 'Şifre genel bir şifre olmamalıdır.',
    'suggestPasswordCommon'     => 'Şifre, yaygın olarak kullanılan 65 binden fazla şifre veya bilgisayar korsanlığı yoluyla sızdırılmış şifreler açısından kontrol edildi.',
    'errorPasswordPersonal'     => 'Parolalar, yeniden oluşturulmuş kişisel bilgileri içeremez.',
    'suggestPasswordPersonal'   => 'E-posta adresiniz veya kullanıcı adınızdaki varyasyonlar, şifreler için kullanılmamalıdır.',
    'errorPasswordTooSimilar'   => 'Şifre, kullanıcı adınıza çok benziyor.',
    'suggestPasswordTooSimilar' => 'Kullanıcı adınızın bazı kısımlarını şifrenizde kullanmayın.',
    'errorPasswordPwned'        => '{0} şifresi, bir veri ihlali nedeniyle açığa çıktı ve güvenliği ihlal edilmiş şifrelerin {2} tanesinde {1, number} kez görüldü.',
    'suggestPasswordPwned'      => '{0} asla şifre olarak kullanılmamalıdır. Herhangi bir yerde kullanıyorsanız hemen değiştirin.',
    'errorPasswordEmpty'        => 'Şifre gerekli.',
    'errorPasswordTooLongBytes' => 'Şifre uzunluğu {param} baytı geçemez.',
    'passwordChangeSuccess'     => 'Şifre başarıyla değiştirildi.',
    'userDoesNotExist'          => 'Şifre değiştirilmedi. Kullanıcı yok.',
    'resetTokenExpired'         => 'Üzgünüz. Sıfırlama anahtarınızın süresi doldu.',

    // Email Globals
    'emailInfo'      => 'Kişi hakkında bazı bilgiler:',
    'emailIpAddress' => 'IP Adresi:',
    'emailDevice'    => 'Cihaz:',
    'emailDate'      => 'Tarih:',

    // 2FA
    'email2FATitle'       => 'İki Faktörlü Kimlik Doğrulama',
    'confirmEmailAddress' => 'E-Posta adresini onayla.',
    'emailEnterCode'      => 'E-posta adresinizi onaylayın.',
    'emailConfirmCode'    => 'Az önce e-posta adresinize gönderdiğimiz 6 haneli kodu girin.',
    'email2FASubject'     => 'Kimlik doğrulama kodunuz',
    'email2FAMailBody'    => 'Kimlik doğrulama kodunuz:',
    'invalid2FAToken'     => 'Kod yanlış.',
    'need2FA'             => 'İki faktörlü doğrulamayı tamamlamanız gerekir.',
    // TOTP 2FA
    'totpTitle'         => 'Two-Factor Authentication',
    'totpEnterCode'     => 'Enter the 6-digit code from your authenticator app.',
    'invalidTotpToken'  => 'The code was incorrect or has expired. Please try again.',
    'needTotp'          => 'Enter the code from your authenticator app.',
    'totpNotConfigured' => 'TOTP two-factor authentication is not configured for this user.',
    // TOTP 2FA — setup
    'totpSetupTitle'         => 'Set Up Two-Factor Authentication',
    'totpSetupIntro'         => 'Scan the QR code below with your authenticator app (Google Authenticator, Authy, etc.).',
    'totpQrAlt'              => 'QR code for authenticator app',
    'totpManualKey'          => 'Or enter this key manually in your app:',
    'totpSetupConfirmIntro'  => 'Once scanned, enter the 6-digit code shown in your app to confirm setup.',
    'totpSetupActivate'      => 'Activate',
    'totpSetupSuccess'       => 'Two-Factor Authentication Enabled',
    'totpSetupSuccessDetail' => 'Your account is now protected with TOTP two-factor authentication.',
    'totpSetupContinue'      => 'Continue',
    'totpSetupInvalidCode'   => 'The code was incorrect. Please try scanning the QR code again.',
    'needVerification'       => 'Hesap aktivasyonunu tamamlamak için e-postanızı kontrol edin.',

    // Activate
    'emailActivateTitle'    => 'E-Posta Aktivasyonu',
    'emailActivateBody'     => 'Az önce size e-posta adresinizi doğrulamak için bir kod içeren bir e-posta gönderdik. Bu kodu kopyalayın ve aşağıya yapıştırın.',
    'emailActivateSubject'  => 'Aktivasyon kodunuz',
    'emailActivateMailBody' => 'Hesabınızı etkinleştirmek ve siteyi kullanmaya başlamak için lütfen aşağıdaki kodu kullanın.',
    'invalidActivateToken'  => 'Kod yanlıştı.',
    'needActivate'          => 'E-posta adresinize gönderilen kodu onaylayarak kaydınızı tamamlamanız gerekmektedir.',
    'activationBlocked'     => 'Giriş yapmadan önce hesabınızı etkinleştirmeniz gerekmektedir.',

    // OAuth
    'unknownOauthProvider' => '{0} is not a configured OAuth provider.',
    'invalidOauthState'    => 'Invalid OAuth state. Please try again.',
    'emailNotFoundInOauth' => 'No email address was returned by the OAuth provider.',
    'oauthEmailUnverified' => 'This email address is already registered. Sign in with your password to link this provider.',
    'oauthAlreadyLinked'   => 'This account is already linked to a different user.',

    // Groups
    'unknownGroup' => '{0} geçerli bir grup değil.',
    'missingTitle' => 'Grupların bir başlığı olmalıdır.',

    // Permissions
    'unknownPermission' => '{0} geçerli bir izin değil.',

    // Password Reset (EN fallback - translation pending)
    'passwordResetTitle'        => 'Reset Your Password',
    'passwordResetIntro'        => 'Enter your email address and we\'ll send you a link to reset your password.',
    'passwordResetSent'         => 'If that email address is in our database, you will receive a password reset link shortly.',
    'passwordResetSubject'      => 'Reset Your Password',
    'passwordResetEmailBody'    => 'Click the link below to reset your password. The link is valid for {0} minutes.',
    'passwordResetButton'       => 'Reset Password',
    'passwordResetFormTitle'    => 'Set New Password',
    'passwordResetFormIntro'    => 'Enter your new password below.',
    'passwordResetSuccess'      => 'Your password has been reset. You can now log in with your new password.',
    'passwordResetTokenInvalid' => 'The password reset link is invalid. Please request a new one.',
    'passwordResetTokenExpired' => 'The password reset link has expired. Please request a new one.',
    'passwordResetNewPassword'  => 'New Password',
    'passwordResetConfirm'      => 'Confirm New Password',
    'passwordResetSubmit'       => 'Set New Password',
    // Force Password Reset (EN fallback)
    'forceResetTitle'        => 'Password Reset Required',
    'forceResetIntro'        => 'For security reasons, you must change your password before continuing.',
    'forceResetSuccess'      => 'Your password has been updated successfully.',
    'forceResetCurrentLabel' => 'Current Password',
    'forceResetNewLabel'     => 'New Password',
    'forceResetConfirmLabel' => 'Confirm New Password',
    'forceResetSubmit'       => 'Update Password',
    'invalidCurrentPassword' => 'The current password you entered is incorrect.',
    // Per-user lockout (EN fallback)
    'userLockedOut' => 'Your account has been temporarily locked due to too many failed login attempts. Please try again in {0} minutes.',
    'userUnlocked'  => 'The account has been unlocked.',
    // Self-service password change (EN fallback)
    'changePasswordTitle'   => 'Change Password',
    'changePasswordSuccess' => 'Your password has been changed successfully.',
    'changePasswordCurrent' => 'Current Password',
    'changePasswordNew'     => 'New Password',
    'changePasswordConfirm' => 'Confirm New Password',
    'changePasswordSubmit'  => 'Update Password',
    // Email change (EN fallback)
    'changeEmailTitle'        => 'Change Email Address',
    'changeEmailIntro'        => 'Enter your new email address below. A confirmation link will be sent to the new address.',
    'changeEmailSent'         => 'A confirmation link has been sent to your new email address. Please check your inbox.',
    'changeEmailSubject'      => 'Confirm Your New Email Address',
    'changeEmailMailBody'     => 'Click the link below to confirm your new email address.',
    'changeEmailButton'       => 'Confirm Email Change',
    'changeEmailSuccess'      => 'Your email address has been updated successfully.',
    'changeEmailTokenInvalid' => 'The confirmation link is invalid or has already been used.',
    'changeEmailTokenExpired' => 'The confirmation link has expired. Please request a new one.',
    'changeEmailLabel'        => 'New Email Address',
    'changeEmailSubmit'       => 'Send Confirmation',
    'changeEmailAlreadyUsed'  => 'That email address is already in use.',
    // OAuth unlinking (EN fallback)
    'unlinkOauthSuccess'    => 'The {0} account has been disconnected.',
    'unlinkOauthNotFound'   => 'No {0} account was found linked to your profile.',
    'unlinkOauthLastMethod' => 'You cannot remove your only authentication method. Please add a password or link another account first.',
    // New device notification (EN fallback)
    'newDeviceSubject'  => 'New sign-in to your account',
    'newDeviceMailBody' => 'A new sign-in was detected on your account from a new device or location.',
    'newDeviceIp'       => 'IP Address',
    'newDeviceDevice'   => 'Device',
    'newDeviceTime'     => 'Time',
    'newDeviceNotYou'   => 'If this wasn\'t you, please change your password immediately.',
    // JWT refresh (EN fallback)
    'invalidRefreshToken' => 'The refresh token is invalid or has expired.',
    'refreshTokenRevoked' => 'The refresh token has been revoked.',
    'revokedToken'        => 'The token has been revoked.',

    // Self-service account management + security notices — newly added, pending translation
    'changePasswordCurrentInvalid'        => 'The current password is incorrect.',
    'changePasswordMismatch'              => 'The new passwords do not match.',
    'changePasswordNeedsEmail'            => 'Add an email address to your account before setting a password.',
    'setPasswordTitle'                    => 'Set a Password',
    'setPasswordIntro'                    => 'Your account has no password yet. Set one to also sign in with your email address and password.',
    'setPasswordSubmit'                   => 'Set Password',
    'setPasswordSuccess'                  => 'Your password has been set.',
    'reauthRequired'                      => 'For your security, please sign in again to continue.',
    'changeEmailUnchanged'                => 'That is already the email address of your account.',
    'changeEmailConfirmTitle'             => 'Confirm Your New Email Address',
    'changeEmailConfirmIntro'             => 'Confirm that you want to use {0} as the email address of your account.',
    'deleteAccountTitle'                  => 'Delete Account',
    'deleteAccountIntro'                  => 'This permanently deletes your account and your personal data. It cannot be undone.',
    'deleteAccountSubmit'                 => 'Delete My Account',
    'deleteAccountSuccess'                => 'Your account has been deleted.',
    'deleteAccountEmailSent'              => 'We sent a confirmation link to your email address. Open it to finish deleting your account.',
    'deleteAccountNeedsEmail'             => 'Add an email address to your account before deleting it, so the deletion can be confirmed.',
    'deleteAccountSubject'                => 'Confirm the Deletion of Your Account',
    'deleteAccountMailBody'               => 'Click the button below to permanently delete your account. If you did not request this, ignore this email and change your password.',
    'deleteAccountButton'                 => 'Delete My Account',
    'deleteAccountConfirmTitle'           => 'Confirm Account Deletion',
    'deleteAccountConfirmIntro'           => 'Your account and your personal data will be permanently deleted.',
    'deleteAccountTokenInvalid'           => 'The deletion link is invalid or has already been used.',
    'deleteAccountTokenExpired'           => 'The deletion link has expired. Please request a new one.',
    'securityNoticeGreeting'              => 'Hi {0},',
    'securityNoticeAdvice'                => 'If this was not you, secure your account now: reset your password and review your active sessions.',
    'securityNoticeFooter'                => 'You are receiving this security notice because of a change to your account.',
    'securityPasswordChangedSubject'      => 'Your Password Was Changed',
    'securityPasswordChangedHeading'      => 'Your password was changed',
    'securityPasswordChangedBody'         => 'The password of your account was just changed.',
    'securityEmailChangeRequestedSubject' => 'Email Change Requested',
    'securityEmailChangeRequestedHeading' => 'A change of your email address was requested',
    'securityEmailChangeRequestedBody'    => 'Someone asked to change the email address of your account to {0}. Nothing changes until the new address is confirmed.',
    'securityEmailChangedSubject'         => 'Your Email Address Was Changed',
    'securityEmailChangedHeading'         => 'Your email address was changed',
    'securityEmailChangedBody'            => 'The email address of your account was changed to {0}. Future notices go to the new address.',
    'securityAccountDeletedSubject'       => 'Your Account Has Been Deleted',
    'securityAccountDeletedHeading'       => 'Your account has been deleted',
    'securityAccountDeletedBody'          => 'Your account was deleted at your request and your personal data has been removed.',
    'securityTotpDisabledSubject'         => 'Two-Factor Authentication Was Turned Off',
    'securityTotpDisabledHeading'         => 'Two-factor authentication was turned off',
    'securityTotpDisabledBody'            => 'Two-factor authentication was turned off for your account.',
    'securitySuspiciousLoginSubject'      => 'Suspicious Sign-in Detected',
    'suspiciousLoginSubject'              => 'Suspicious Sign-in Detected',
    'suspiciousLoginHeading'              => 'We noticed an unusual sign-in to your account',
    'suspiciousLoginGreeting'             => 'Hi %s,',
    'suspiciousLoginBody'                 => 'A successful sign-in to your account looked different from your usual activity. If this was you, no action is needed. If you do not recognise it, secure your account immediately.',
    'suspiciousLoginWhen'                 => 'When',
    'suspiciousLoginIp'                   => 'IP address',
    'suspiciousLoginAgent'                => 'Device / Browser',
    'suspiciousLoginFlags'                => 'Reasons',
    'suspiciousLoginAdvice'               => 'If this was not you: change your password immediately, review the active sessions on your account, and enable two-factor authentication.',
    'suspiciousLoginFooter'               => 'You are receiving this email because suspicious-login alerts are enabled for your account.',

    // Self-service account management + security notices — newly added, pending translation
    'changeEmailInvalid' => 'Please enter a valid email address.',

    // Self-service account management + security notices — newly added, pending translation
    'deleteAccountFailed' => 'Your account could not be deleted. Please try again later.',
];
