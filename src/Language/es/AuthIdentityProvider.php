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

// OpenID Connect provider (AuthIdentityProvider) language file
return [
    // Errors
    'errorTitle'           => 'La solicitud de inicio de sesión ha fallado',
    'unknownClient'        => 'La aplicación es desconocida o ya no puede usar este inicio de sesión.',
    'invalidRedirectUri'   => 'La aplicación envió una solicitud de inicio de sesión no válida, por lo que no se te ha devuelto a ella.',
    'invalidRequest'       => 'La solicitud de inicio de sesión no es válida.',
    'requestExpired'       => 'Esta solicitud de inicio de sesión ha caducado. Vuelve a empezar desde la aplicación.',
    'serverError'          => 'El inicio de sesión con este sitio no está disponible temporalmente.',
    'invalidLogoutRequest' => 'La solicitud de cierre de sesión no es válida.',

    // Consent
    'consentTitle'       => '¿Permitir el acceso?',
    'consentIntro'       => '{0} quiere acceder a tu cuenta.',
    'consentSignedInAs'  => 'Sesión iniciada como {0}',
    'consentScopesIntro' => 'Si lo permites, la aplicación podrá:',
    'scopeOpenid'        => 'Confirmar quién eres',
    'scopeProfile'       => 'Ver tu perfil básico (nombre y nombre de usuario)',
    'scopeEmail'         => 'Ver tu dirección de correo electrónico',
    'scopeOfflineAccess' => 'Mantener el acceso aunque no la estés usando',
    'scopeCustom'        => 'Usar el permiso «{0}»',
    'consentAllow'       => 'Permitir',
    'consentDeny'        => 'Denegar',

    // RP-initiated logout
    'logoutTitle'         => 'Cerrar sesión',
    'logoutConfirm'       => '¿Quieres cerrar la sesión en este sitio?',
    'logoutConfirmClient' => '{0} ha solicitado cerrar tu sesión.',
    'logoutSubmit'        => 'Cerrar sesión',
    'logoutCancel'        => 'Mantener la sesión',
    'logoutDone'          => 'Has cerrado la sesión.',

    // Connected apps (account page)
    'appsTitle'   => 'Aplicaciones conectadas',
    'appsIntro'   => 'Aplicaciones a las que has permitido usar tu cuenta para iniciar sesión.',
    'appsEmpty'   => 'Ninguna aplicación tiene acceso a tu cuenta.',
    'appsGranted' => 'Permitida el {0}',
    'appsScopes'  => 'Acceso',
    'appsRevoke'  => 'Quitar el acceso',
    'appRevoked'  => 'Acceso retirado. La aplicación tendrá que volver a solicitarlo.',
    'appNotFound' => 'Esa aplicación no tiene acceso a tu cuenta.',
];
