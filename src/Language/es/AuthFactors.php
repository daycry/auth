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
    // Single-factor password length profile (NIST SP 800-63B-4)
    'errorPasswordLengthSingleFactor' => 'La contraseña debe tener al menos {0} caracteres mientras la cuenta esté protegida solo por la contraseña. Activa un segundo factor (aplicación de autenticación, llave de acceso o SMS) para usar una contraseña más corta.',

    // Trusted devices (every 2FA action)
    'trustThisDevice' => 'Confiar en este dispositivo durante {0} días',

    // HMAC-SHA256 request signing
    'hmacInvalidSignature' => 'Firma de la petición no válida o caducada.',

    // SMS two-factor authentication
    'smsTitle'            => 'Verificación por SMS',
    'smsNeedCode'         => 'Introduce el código que te enviamos por SMS para terminar de iniciar sesión.',
    'smsSendPrompt'       => 'Enviaremos un código de 6 dígitos al {0}.',
    'smsSendCode'         => 'Enviar código',
    'smsEnterCode'        => 'Introduce el código de 6 dígitos enviado al {0}.',
    'smsResend'           => 'Enviar un código nuevo',
    'smsCodeMessage'      => '{0} es tu código de verificación. Caduca en {1} minutos. No lo compartas nunca.',
    'smsCodeSent'         => 'Te hemos enviado un código de verificación por SMS.',
    'smsInvalidCode'      => 'El código no es válido o ha caducado.',
    'smsInvalidPhone'     => 'Introduce el número en formato internacional, por ejemplo +15551234567.',
    'smsSendFailed'       => 'No se pudo enviar el SMS. Inténtalo de nuevo más tarde.',
    'smsResendTooSoon'    => 'Espera {0} segundos antes de pedir otro código.',
    'smsTooManyCodes'     => 'Se han pedido demasiados códigos. Inténtalo de nuevo dentro de una hora.',
    'smsNoPendingPhone'   => 'No hay ningún número de teléfono pendiente de verificar.',
    'smsNotEnrolled'      => 'Esta cuenta no tiene ningún número de teléfono verificado.',
    'smsPhoneTitle'       => 'Verificación en dos pasos por SMS',
    'smsRestrictedNotice' => 'Los códigos por SMS son menos seguros que una aplicación de autenticación o una llave de acceso (pueden interceptarse o desviarse con un duplicado de SIM). Usa el SMS como alternativa.',
    'smsPhoneCurrent'     => 'Teléfono verificado: {0}',
    'smsPhoneNone'        => 'No hay ningún número de teléfono configurado.',
    'smsPhoneLabel'       => 'Número de móvil (formato internacional)',
    'smsPhoneAdd'         => 'Añadir teléfono',
    'smsPhoneReplace'     => 'Sustituir teléfono',
    'smsPhoneRemove'      => 'Eliminar teléfono',
    'smsPhoneVerified'    => 'Tu número de teléfono está verificado y ya protege tus inicios de sesión.',
    'smsPhoneRemoved'     => 'Se ha eliminado tu número de teléfono.',

    // LDAP / Active Directory
    'ldapPasswordManaged' => 'Esta cuenta inicia sesión con el directorio de tu organización. Cambia o restablece la contraseña allí.',
];
