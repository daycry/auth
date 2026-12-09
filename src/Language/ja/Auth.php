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
    'unknownAuthenticator'  => '{0} は有効なオーセンティケーターではありません。', // '{0} is not a valid authenticator.'
    'unknownUserProvider'   => '使用するユーザープロバイダーを決定できません。', // 'Unable to determine the User Provider to use.'
    'invalidUser'           => '指定されたユーザーを見つけることができません。', // 'Unable to locate the specified user.'
    'bannedUser'            => '現在あなたはアクセスが禁止されているため、ログインできません。', // 'Can not log you in as you are currently banned.'
    'logOutBannedUser'      => 'アクセスが禁止されたため、ログアウトされました。', // 'You have been logged out because you have been banned.'
    'badAttempt'            => 'ログインできません。認証情報を確認してください。', // 'Unable to log you in. Please check your credentials.'
    'noPassword'            => 'パスワードのないユーザーは認証できません。', // 'Cannot validate a user without a password.'
    'invalidPassword'       => 'ログインできません。パスワードを確認してください。', // 'Unable to log you in. Please check your password.'
    'noToken'               => 'すべてのリクエストは、{0}ヘッダーにBearerトークンが必要です。', // 'Every request must have a bearer token in the {0} header.'
    'badToken'              => 'アクセストークンが無効です。', // 'The access token is invalid.'
    'oldToken'              => 'アクセストークンの有効期限が切れています。', // 'The access token has expired.'
    'noUserEntity'          => 'パスワード検証のため、Userエンティティを指定する必要があります。', // 'User Entity must be provided for password validation.'
    'invalidEmail'          => 'メールアドレスが一致しません。', // 'Unable to verify the email address matches the email on record.'
    'unableSendEmailToUser' => '申し訳ありませんが、メールの送信に問題がありました。 "{0}"にメールを送信できませんでした。', // 'Sorry, there was a problem sending the email. We could not send an email to "{0}".'
    'throttled'             => 'このIPアドレスからのリクエストが多すぎます。 {0}秒後に再試行できます。', // 'Too many requests made from this IP address. You may try again in {0} seconds.'
    'notEnoughPrivilege'    => '目的の操作を実行するために必要な権限がありません。', // 'You do not have the necessary permission to perform the desired operation.'
    // JWT Exceptions
    'invalidJWT'     => 'トークンが無効です。', // 'The token is invalid.'
    'expiredJWT'     => 'トークンの有効期限が切れています。', // 'The token has expired.'
    'beforeValidJWT' => 'このトークンはまだ使えません。', // 'The token is not yet available.'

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

    'email'           => 'メールアドレス', // 'Email Address'
    'username'        => 'ユーザー名', // 'Username'
    'password'        => 'パスワード', // 'Password'
    'passwordConfirm' => 'パスワード（再）', // 'Password (again)'
    'haveAccount'     => 'すでにアカウントをお持ちの方', // 'Already have an account?'
    'token'           => 'トークン', // 'Token'

    // Buttons
    'confirm' => '確認する', // 'Confirm'
    'send'    => '送信する', // 'Send'

    // Registration
    'register'         => '登録', // 'Register'
    'registerDisabled' => '現在、登録はできません。', // 'Registration is not currently allowed.'
    'registerSuccess'  => 'ようこそ！', // 'Welcome aboard!'

    // Login
    'login'              => 'ログイン', // 'Login'
    'needAccount'        => 'アカウントが必要な方', // 'Need an account?'
    'rememberMe'         => 'ログイン状態を保持する', // 'Remember me?'
    'forgotPassword'     => 'パスワードをお忘れの方', // 'Forgot your password?'
    'useMagicLink'       => 'ログインリンクを使用する', // 'Use a Login Link'
    'magicLinkSubject'   => 'あなたのログインリンク', // 'Your Login Link'
    'magicTokenNotFound' => 'リンクを確認できません。', // 'Unable to verify the link.'
    'magicLinkExpired'   => '申し訳ございません、リンクは切れています。', // 'Sorry, link has expired.'
    'checkYourEmail'     => 'メールをチェックしてください！', // 'Check your email!'
    'magicLinkDetails'   => 'ログインリンクが含まれたメールを送信しました。これは {0} 分間だけ有効です。', // 'We just sent you an email with a Login link inside. It is only valid for {0} minutes.'
    'magicLinkDisabled'  => 'マジックリンクは使えません。', // 'Use of MagicLink is currently not allowed.'
    'successLogout'      => '正常にログアウトしました。', // 'You have successfully logged out.'
    'backToLogin'        => 'ログインに戻る', // 'Back to Login'

    // Passwords
    'errorPasswordLength'       => 'パスワードは最低でも {0, number} 文字でなければなりません。', // 'Passwords must be at least {0, number} characters long.'
    'suggestPasswordLength'     => 'パスフレーズ（最大255文字）は、覚えやすく、より安全なパスワードになります。', // 'Pass phrases - up to 255 characters long - make more secure passwords that are easy to remember.'
    'errorPasswordCommon'       => 'パスワードは一般的なものであってはなりません。', // 'Password must not be a common password.'
    'suggestPasswordCommon'     => 'パスワードは、65,000を超える一般的に使用されるパスワード、またはハッキングによって漏洩したパスワードに対してチェックされました。', // 'The password was checked against over 65k commonly used passwords or passwords that have been leaked through hacks.'
    'errorPasswordPersonal'     => 'パスワードは、個人情報を再ハッシュ化したものを含むことはできません。', // 'Passwords cannot contain re-hashed personal information.'
    'suggestPasswordPersonal'   => 'メールアドレスやユーザー名のバリエーションは、パスワードに使用しないでください。', // 'Variations on your email address or username should not be used for passwords.'
    'errorPasswordTooSimilar'   => 'パスワードがユーザー名と似すぎています。', // 'Password is too similar to the username.'
    'suggestPasswordTooSimilar' => 'パスワードにユーザー名の一部を使用しないでください。', // 'Do not use parts of your username in your password.'
    'errorPasswordPwned'        => 'パスワード {0} はデータ漏洩により公開されており、{2} の漏洩したパスワード中で {1, number} 回見られます。', // 'The password {0} has been exposed due to a data breach and has been seen {1, number} times in {2} of compromised passwords.'
    'suggestPasswordPwned'      => '{0} は絶対にパスワードとして使ってはいけません。もしどこかで使っていたら、すぐに変更してください。', // '{0} should never be used as a password. If you are using it anywhere change it immediately.'
    'errorPasswordEmpty'        => 'パスワードが必要です。', // 'A Password is required.'
    'errorPasswordTooLongBytes' => '{param} バイトを超えるパスワードは設定できません。', // 'Password cannot exceed {param} bytes in length.'
    'passwordChangeSuccess'     => 'パスワードの変更に成功しました', // 'Password changed successfully'
    'userDoesNotExist'          => 'パスワードは変更されていません。ユーザーは存在しません', // 'Password was not changed. User does not exist'
    'resetTokenExpired'         => '申し訳ありません。リセットトークンの有効期限が切れました。', // 'Sorry. Your reset token has expired.'

    // Email Globals
    'emailInfo'      => '本人に関する情報:', // 'Some information about the person:'
    'emailIpAddress' => 'IPアドレス:', // 'IP Address:'
    'emailDevice'    => 'デバイス:', // 'Device:'
    'emailDate'      => '日時:', // 'Date:'

    // 2FA
    'email2FATitle'       => '二要素認証', // 'Two Factor Authentication'
    'confirmEmailAddress' => 'メールアドレスを確認してください。', // 'Confirm your email address.'
    'emailEnterCode'      => 'メールを確認してください', // 'Confirm your Email'
    'emailConfirmCode'    => '先ほどあなたのメールアドレスにお送りした 6桁のコードを入力してください。', // 'Enter the 6-digit code we just sent to your email address.'
    'email2FASubject'     => '認証コード', // 'Your authentication code'
    'email2FAMailBody'    => 'あなたの認証コード:', // 'Your authentication code is:'
    'invalid2FAToken'     => 'コードが間違っています。', // 'The code was incorrect.'
    'need2FA'             => '二要素認証を完了させる必要があります。', // 'You must complete a two-factor verification.'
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
    'needVerification'       => 'アカウントの有効化を完了するために、メールを確認してください。', // 'Check your email to complete account activation.'

    // Activate
    'emailActivateTitle'    => 'メールアクティベーション', // 'Email Activation'
    'emailActivateBody'     => 'メールアドレスを確認するために、コードを送信しました。以下にコピーペーストしてください。', // 'We just sent an email to you with a code to confirm your email address. Copy that code and paste it below.'
    'emailActivateSubject'  => 'アクティベーションコード', // 'Your activation code'
    'emailActivateMailBody' => '以下のコードを使用してアカウントを有効化し、サイトの利用を開始してください。', // 'Please use the code below to activate your account and start using the site.'
    'invalidActivateToken'  => 'コードが間違っています。', // 'The code was incorrect.'
    'needActivate'          => 'メールアドレスに送信されたコードを確認し、登録を完了する必要があります。', // 'You must complete your registration by confirming the code sent to your email address.'
    'activationBlocked'     => 'ログインする前にアカウントを有効化する必要があります。', // 'You must activate your account before logging in.'

    // OAuth
    'unknownOauthProvider' => '{0} is not a configured OAuth provider.',
    'invalidOauthState'    => 'Invalid OAuth state. Please try again.',
    'emailNotFoundInOauth' => 'No email address was returned by the OAuth provider.',
    'oauthEmailUnverified' => 'This email address is already registered. Sign in with your password to link this provider.',
    'oauthAlreadyLinked'   => 'This account is already linked to a different user.',

    // Groups
    'unknownGroup' => '{0} は有効なグループではありません。', // '{0} is not a valid group.'
    'missingTitle' => 'グループにはタイトルが必要です。', // 'Groups must have a title.'

    // Permissions
    'unknownPermission' => '{0} は有効なパーミッションではありません。', // '{0} is not a valid permission.'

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

    // MFA policy, recovery and portable account data.
    'mfaEnrollmentRequired'              => 'Set up two-factor authentication to continue.',
    'mfaVerificationRequired'            => 'Verify a second factor to continue.',
    'mfaLastFactorRequired'              => 'Your account requires at least one second factor.',
    'recoveryCodesRegenerate'            => 'Generate new recovery codes',
    'recoveryCodesRegenerateDescription' => 'New codes replace every previous recovery code. Confirm your identity before continuing.',
    'recoveryCodesUnavailable'           => 'Set up TOTP or a passkey before generating recovery codes.',
    'recoveryCode'                       => 'Recovery code',
    'stepUpTitle'                        => 'Confirm your identity',
    'stepUpDescription'                  => 'Use your password, authenticator code or passkey to continue.',
    'stepUpPasskey'                      => 'Confirm with a passkey',
    'stepUpTotp'                         => 'Authenticator code',
    'stepUpInvalid'                      => 'The verification failed. Try again.',
    'exportAccountData'                  => 'Download account data',
    'dataExportTooLarge'                 => 'This account is too large to download here. Contact an administrator for a complete export.',
];
