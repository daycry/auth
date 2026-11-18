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
    // CAPTCHA
    'captchaRequired'    => 'Completa la verificación de seguridad.',
    'captchaFailed'      => 'La verificación de seguridad ha fallado. Inténtalo de nuevo.',
    'captchaUnavailable' => 'No se ha podido completar la verificación de seguridad en este momento. Inténtalo de nuevo en unos instantes.',
    'captchaNoScript'    => 'Activa JavaScript para completar la verificación de seguridad.',

    // Consent / terms
    'consentLegend'       => 'Acuerdos',
    'consentAccept'       => 'Acepto {0}',
    'consentRead'         => 'leer',
    'consentOptional'     => '(opcional)',
    'consentRequired'     => 'Debes aceptar {0} para continuar.',
    'consentTitle'        => 'Condiciones y consentimientos',
    'consentIntro'        => 'Revisa los documentos que has aceptado. Desmarca uno opcional para retirar tu consentimiento.',
    'consentPending'      => 'Revisa y acepta las condiciones actualizadas para continuar.',
    'consentStillPending' => 'Debes aceptar todos los documentos obligatorios para continuar.',
    'consentVersion'      => 'versión {0}',
    'consentRequiredNote' => 'Los documentos obligatorios no se pueden retirar aquí. Para dejar de usar el servicio, elimina tu cuenta desde la configuración de seguridad.',
    'consentSubmit'       => 'Guardar',
    'consentSaved'        => 'Se han guardado tus preferencias.',
    'featureDisabled'     => 'Esta funcionalidad no está habilitada.',

    // Impersonation
    'impersonationDisabled'             => 'La suplantación de usuarios no está habilitada.',
    'impersonationNotAuthenticated'     => 'Debes iniciar sesión para suplantar a un usuario.',
    'impersonationForbidden'            => 'No tienes permiso para suplantar usuarios.',
    'impersonationSelf'                 => 'No puedes suplantarte a ti mismo.',
    'impersonationTargetBanned'         => 'No se puede suplantar a usuarios bloqueados.',
    'impersonationTargetProtected'      => 'Este usuario no se puede suplantar.',
    'impersonationNested'               => 'Termina primero la suplantación actual.',
    'impersonationNotInteractive'       => 'Vuelve a iniciar sesión con tus credenciales para suplantar a un usuario.',
    'impersonationConfirmationRequired' => 'Confirma tu identidad para suplantar a un usuario.',
    'impersonationStarted'              => 'Ahora has iniciado sesión como {0}.',
    'impersonationStopped'              => 'Has vuelto a tu propia cuenta.',
    'impersonationNotActive'            => 'No estás suplantando a nadie.',
    'impersonationActionRefused'        => 'Esta acción no está disponible mientras suplantas a un usuario.',
    'impersonationBanner'               => 'Has iniciado sesión como {0} (suplantado por {1}).',
    'impersonationStop'                 => 'Volver a mi cuenta',
];
