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
    // Organizations
    'disabled'         => 'Las organizaciones no están habilitadas.',
    'notFound'         => 'Organización no encontrada.',
    'forbidden'        => 'No tienes permiso para hacer esto en esta organización.',
    'lastOwner'        => 'Una organización debe conservar al menos un propietario.',
    'ownerRequired'    => 'Solo un propietario puede conceder, cambiar o retirar el rol de propietario.',
    'unknownRole'      => 'Rol de organización desconocido: {0}',
    'alreadyMember'    => 'Este usuario ya es miembro de la organización.',
    'memberNotFound'   => 'Miembro no encontrado.',
    'slugTaken'        => 'Este identificador de organización ya está en uso.',
    'invalidInput'     => 'La solicitud contiene datos no válidos.',
    'creationDisabled' => 'No puedes crear organizaciones.',
    'limitReached'     => 'Has alcanzado el número máximo de organizaciones.',
    'invitationLimit'  => 'Esta organización tiene demasiadas invitaciones pendientes.',

    // Invitations
    'invitationInvalid'       => 'Esta invitación no es válida o ha caducado.',
    'invitationEmailMismatch' => 'Inicia sesión con la dirección de correo invitada para aceptar esta invitación.',
    'invitationAccepted'      => 'Te has unido a {0}.',
    'invitationSendFailed'    => 'No se pudo enviar el correo de invitación.',
    'invitationSubject'       => 'Te han invitado a unirte a {0}',
    'invitationBody'          => '{0} te ha invitado a unirte a la organización {1} con el rol «{2}».',
    'invitationSomeone'       => 'Alguien',
    'invitationButton'        => 'Aceptar invitación',
    'invitationExpires'       => 'Esta invitación caduca el {0}.',
    'invitationIgnore'        => 'Si no esperabas esta invitación, puedes ignorar este correo.',

    // Enterprise SSO
    'ssoTitle'           => 'Inicio de sesión único',
    'ssoIntro'           => 'Introduce tu correo de trabajo para continuar en la página de acceso de tu organización.',
    'ssoContinue'        => 'Continuar',
    'ssoUnavailable'     => 'El inicio de sesión único no está disponible para esta dirección. Inicia sesión con tu contraseña.',
    'ssoFailed'          => 'El inicio de sesión único ha fallado. Inténtalo de nuevo.',
    'ssoRequired'        => 'Tu organización exige el inicio de sesión único. Usa «Iniciar sesión con SSO» para continuar.',
    'ssoNotProvisioned'  => 'Tu cuenta no está habilitada para esta organización. Contacta con tu administrador.',
    'ssoSuspended'       => 'Tu acceso a esta organización está suspendido. Contacta con tu administrador.',
    'ssoSamlUnavailable' => 'El inicio de sesión único SAML no está instalado en este servidor.',
];
