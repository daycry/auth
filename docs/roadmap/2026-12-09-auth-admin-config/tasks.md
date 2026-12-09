# Seguimiento del panel de configuración

| Fase | Estado | Entrega y trabajo pendiente |
|---|---|---|
| F0 · Inventario | Parcial | El catálogo clasifica las propiedades públicas de siete familias del paquete y marca las que requieren despliegue. Queda detallar las opciones anidadas, las dependencias externas y los puntos de activación por consumidor. |
| F1 · Consulta | Implementada | Activación explícita, HTTPS en producción, sesión interactiva, comprobación reciente de TOTP o passkey y permisos fijados en la configuración de despliegue. Las vistas ocultan material protegido. |
| F2 · Edición inicial | Implementada | Edición de valores escalares revisados, borradores inmutables, revisión, publicación transaccional con auditoría y recuperación por revisión o desde consola. |
| F3 · Cobertura y recursos | Parcial | El panel registra, renombra, rota y revoca clientes OIDC. Emite, rota y revoca tokens SCIM por organización, y renombra, habilita o deshabilita conexiones SSO existentes. Quedan la edición de los ajustes de confianza de OIDC y el alta y la rotación de credenciales de SSO. |
| F4 · Secretos y cambios críticos | Parcial | Aprobación por un segundo operador con caducidad y referencias preaprovisionadas para la contraseña de enlace LDAP. Quedan las demás integraciones de secretos y el aprovisionamiento y la rotación coordinados con el despliegue. |
| F5 · Aceptación y operación | Parcial | Guía de activación y pruebas de regresión locales. Quedan el ensayo en la aplicación anfitriona, dos procesos de preproducción y el motor de base de datos de destino. |

Las capacidades de la consola se conceden en `AuthAdmin` por UUID. Las aplicaciones que añadan flujos de administración o recuperación de cuentas deben proteger también las identidades de los operadores admitidos. [Guía del operador](../../36-configuration-admin.md)

## Verificación local

La suite del panel pasó con PHP 8.2 y 8.5, con 16 pruebas y 116 aserciones. Comprueba acceso, CSRF, caducidad de la aprobación, revisiones obsoletas, recuperación por consola, ámbito de las organizaciones y ejecución de solicitudes OIDC, SCIM y SSO. La ejecución conjunta con los comandos y el repositorio de SSO pasó 31 pruebas y 214 aserciones en PHP 8.5.
