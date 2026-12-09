# Plan de administración web de Daycry Auth

**Estado** En implementación · **Fecha** 9 de diciembre de 2026

[Seguimiento de la ejecución](tasks.md)

## Objetivo

Ampliar el panel de Daycry Auth para consultar la configuración efectiva, preparar cambios, publicarlos y recuperar una revisión anterior. El panel mostrará cada opción con su origen, ámbito, permisos y forma de activación. La aplicación que instala el paquete decidirá qué entornos habilitan el panel y qué operadores pueden usarlo.

La propuesta reutiliza los controladores y vistas administrativas de CodeIgniter. Los formularios y las posibles integraciones internas llaman al mismo servicio de aplicación. La primera entrega utiliza las vistas del paquete y sesiones del mismo origen.

## Punto de partida

- Daycry Auth ya ofrece pantallas para usuarios, grupos y permisos. La aplicación consumidora registra las rutas administrativas y aplica sus filtros. El nuevo módulo necesita sus propias rutas y una comprobación de permisos en el servicio que ejecuta cada operación. [Panel actual](../../06-authorization.md#admin-panel)
- El paquete combina lecturas mediante `setting()` con lecturas directas de configuración. `Auth::getProvider()` usa la clase configurada para crear el proveedor y `Auth::routes()` consulta los flags de organizaciones, SSO, SCIM y OIDC al registrar rutas. Una escritura genérica en Settings no garantiza que todos los consumidores lean el nuevo valor. [Configuración del paquete](../../02-configuration.md) · [CodeIgniter Settings](https://github.com/codeigniter4/settings)
- El filtro `MfaRequiredFilter` depende de que la política general exija MFA al usuario. El panel necesita una condición de acceso propia. El registro `AuditLogger` y los repositorios existentes de SSO, tokens SCIM y clientes OIDC ofrecen puntos de integración. [Filtros de autenticación](../../04-filters.md) · [SCIM](../../34-scim.md#extension-points) · [OIDC](../../35-oidc-provider.md#extending)

## Cobertura de configuración

El inventario inicial cubrirá las propiedades de `Auth`, `AuthSecurity`, `AuthOAuth`, `AuthLdap`, `AuthOrganizations`, `AuthIdentityProvider` y `AuthWebhooks`, incluidas sus claves anidadas. También registrará las extensiones que la aplicación anfitriona decida exponer. Cada entrada tendrá tipo, rango o valores permitidos, valor efectivo redactado, origen, ámbito, dependencias, permiso y modo de activación.

El inventario incluirá las dependencias de correo, JWT, cifrado y seguridad de CodeIgniter que use Daycry Auth. El panel indicará qué valores pertenecen a la aplicación anfitriona y qué operación permite modificarlos.

| Familia | Qué podrá hacer el operador | Modo previsto |
|---|---|---|
| Cuenta y experiencia | Gestionar registro, consentimientos, retención y opciones operativas de sesión y dispositivos | Edición y publicación con revisión |
| Políticas de acceso | Gestionar autenticadores habilitados, acciones, MFA, límites y grupos de asignación cuando existan adaptadores aprobados | Validación de dependencias y aprobación reforzada si cambia el acceso |
| Integraciones y secretos | Configurar OAuth, LDAP, CAPTCHA, SMS y webhooks con formularios propios. Reemplazar credenciales o referencias mediante el almacén de secretos | Publicación versionada y pruebas de conectividad autorizadas |
| Identidad y organizaciones | Gestionar clientes OIDC, conexiones SSO y tokens SCIM con sus repositorios. Aplicar los permisos y el ámbito de cada organización | Operaciones de alta, actualización, rotación y revocación por recurso |
| Arranque y despliegue | Consultar la configuración efectiva del proveedor de usuarios, servicios PHP, tablas, conexión y montaje de rutas. Preparar una solicitud con el impacto y la activación del cambio | Operación de despliegue supervisada. La política de acceso del propio panel se fija fuera de la web |

El catálogo distinguirá qué cambia en la próxima petición, qué exige renovar sesiones y qué necesita recargar procesos, ejecutar migraciones o desplegar. La selección de extensiones PHP se limitará a identificadores registrados por el despliegue. Cualquier opción que siga dependiendo de código o infraestructura tendrá visible su modo de aplicación y su procedimiento.

## Acceso al panel

- **Activación explícita.** Proponer `/admin/auth/config` como prefijo configurable. Registrar rutas explícitas al habilitar el módulo. Exigir HTTPS, sesión interactiva completa y MFA para todo el panel, incluso si la aplicación no exige MFA al usuario para el resto de rutas. Una sesión recordada, una acción de autenticación pendiente o una suplantación quedan fuera del panel.
- **Permisos por operación y ámbito.** Proponer capacidades de consulta, edición de borradores, publicación, gestión de secretos y aprobación de políticas. Comprobarlas en cada petición y al operar sobre la clave, revisión u organización. Un administrador de una organización solo recibe las operaciones delegadas sobre sus recursos. [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- **Protección contra escalada desde el panel existente.** Vincular el acceso a operadores admitidos por una política de despliegue. Revisar los caminos de usuarios, grupos, permisos y credenciales que podrían otorgar acceso al panel o transferir el control de uno de esos operadores. Probar también el efecto de permisos comodín y revocados.
- **Confirmación del cambio exacto.** Antes de publicar o revertir configuraciones, exigir una prueba reciente del operador. Para claves, emisores, autenticadores, federación y políticas críticas, vincular la aprobación al usuario, entorno, revisión base y contenido, con caducidad y uso único. Requerir dos operadores distintos para publicar estos cambios desde web. Un despliegue con un único operador mantiene una vía de aplicación supervisada por consola. [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) · [OWASP Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html)
- **Controles de navegador.** CSRF en las mutaciones, cookies de sesión seguras compatibles con los flujos federados, respuestas de configuración con `Cache-Control: no-store`, vistas con escape contextual y límites de intentos y de publicación. La autorización se comprueba igualmente aunque la interfaz oculte una opción.

## Publicación y recuperación

El módulo tendrá un catálogo versionado en código, un servicio que autorice y valide las operaciones y un repositorio de borradores y revisiones. El resolvedor aplicará primero los valores que el despliegue haya fijado. Para las claves editables consultará la revisión activa y recuperará la configuración heredada cuando no exista una sobreescritura. Restablecer una opción equivale a volver a ese valor heredado.

1. **Borrador.** El operador revisa el valor vigente y su origen. Guarda cambios sobre una revisión base. El servicio acepta claves del catálogo y valida tipos, permisos, ámbito, dependencias y límites en servidor.
2. **Validación y revisión.** Presentar diferencias redactadas, impacto, momento de activación y operación de recuperación disponible. Al aprobar un cambio sensible, sellar una propuesta inmutable. Cualquier edición posterior invalida esa aprobación.
3. **Activación.** Publicar cada conjunto como una revisión completa. Actualizar el puntero activo y registrar el evento de auditoría en una misma transacción de base de datos. Rechazar la publicación si cambió la revisión base y permitir reintentos sin duplicar la activación. Las comprobaciones externas se hacen fuera de esa transacción.
4. **Lectura coherente.** Resolver una sola revisión por petición o trabajo. Mantener el comportamiento de Settings y de la configuración de la aplicación para las claves que aún no tengan una revisión web aplicable. Ante cambios de rutas o procesos persistentes, verificar cuándo observa la nueva revisión cada consumidor antes de anunciarla como activa. Definir qué hacer con un login federado iniciado antes de un cambio de confianza u origen.
5. **Recuperación.** Revertir mediante una nueva revisión auditada, con validación de compatibilidad y de la vigencia de las referencias secretas. Disponer de una orden de consola autorizada para activar una revisión conocida si falla el inicio de sesión web. Ensayar esa recuperación antes de habilitar la edición en producción.

### Secretos y auditoría

- La base de configuración guardará referencias versionadas a secretos. Usar un gestor de secretos o un almacén cifrado con claves custodiadas fuera de la base y del panel. Los formularios muestran estado y versión y aceptan reemplazos. Preservar el tratamiento específico de los tokens SCIM y secretos de cliente OIDC que sus repositorios almacenan como hashes.
- Preparar una versión de secreto y validar la referencia antes de activarla. Ante un fallo de publicación, mantener el puntero anterior y caducar o reconciliar la referencia preparada. Los diagnósticos de conectividad utilizan destinos y credenciales de su integración aprobada con una política de salida acotada.
- Registrar quién propuso, aprobó, publicó o revirtió, el ámbito, las claves afectadas, la revisión, el resultado y el identificador de correlación. Redactar valores sensibles en respuestas, historial, diferencias, exportaciones y errores. Restringir el acceso al histórico y aplicar una política de retención. [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## Fases y criterios de aceptación

| Fase | Entrega | Criterio de aceptación | Esfuerzo orientativo |
|---|---|---|---|
| F0 · Inventario | Catálogo de claves, consumidores, dependencias y modos de activación. Modelo de acceso del panel y mapa de operaciones existentes | Cada familia de configuración tiene propietario y modo de gestión. Se identifican las lecturas que requieren adaptación y las rutas que dependen de flags | 2–3 días |
| F1 · Panel de consulta | Rutas optativas, política de acceso independiente, consulta enmascarada y origen de valores | Un operador admitido con MFA consulta su ámbito. Sesiones pendientes, recordadas, suplantadas o con permisos revocados quedan bloqueadas | 3–5 días |
| F2 · Primera edición segura | Borradores, validación, diferencias, publicación atómica, auditoría y recuperación por consola para una familia no secreta | Un cambio validado llega al consumidor previsto y se puede revertir. Un valor inválido, un conflicto de revisión o un fallo de auditoría deja intacta la revisión activa | 4–7 días |
| F3 · Cobertura y recursos | Añadir formularios y adaptadores por familia. Conectar OIDC, SSO y SCIM a sus operaciones de repositorio | Todas las opciones inventariadas indican su modo de gestión. Un operador delegado solo ve y modifica los recursos de su organización | 4–7 días |
| F4 · Secretos y cambios críticos | Almacén de secretos, rotación, aprobación ligada a revisión y activación coordinada con el despliegue | Un fallo de rotación o de publicación conserva una ruta de recuperación. Cada aprobación aplica exactamente a la revisión revisada y se consume una vez | 5–8 días |
| F5 · Aceptación y operación | Pruebas de extremo a extremo, cobertura de regresión, guía del operador y ensayo en preproducción | Se demuestra gestión con dos procesos, acceso tras revocación de permisos y recuperación cuando una configuración interrumpe el acceso web | 3–5 días |

Estimación inicial de **21–35 días de trabajo** para una persona con un entorno de prueba disponible. La primera edición segura se entrega al cerrar F2, en unos **9–15 días**. F0 ajustará la estimación según las opciones personalizadas y el mecanismo de secretos del despliegue.

## Pruebas de aceptación obligatorias

| Control | Evidencia esperada |
|---|---|
| Acceso directo | Acceso sin sesión, sin MFA, durante suplantación o tras revocar el permiso bloqueado en todas las rutas y operaciones |
| Autorización por recurso | Usuario de otra organización, clave fuera del catálogo, asignación de privilegios a uno mismo y acceso a una revisión fuera de ámbito rechazados |
| Cambios confirmados | Cambiar el contenido tras aprobarlo, repetir una confirmación o publicar sobre una revisión obsoleta no activa ningún cambio |
| Coherencia | Dos publicaciones concurrentes se resuelven sin perder cambios. Un fallo de persistencia o de auditoría mantiene la revisión anterior. Dos procesos cargan revisiones completas |
| Secretos | Lecturas, historial, exportaciones, errores y auditoría muestran referencias redactadas. Se ensayan rotación y fallo de proveedor externo |
| Recuperación | Se restaura una revisión válida desde consola con el panel inaccesible. El operador de respaldo conserva el acceso |
| Regresión | PHPUnit en la versión mínima de PHP y en CI, análisis estático, pruebas de las rutas HTML y de cualquier API documentada, y pruebas de despliegue en el motor de base de datos utilizado |
