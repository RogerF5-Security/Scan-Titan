# Comandos de verificación

Cada hallazgo incluye un comando PowerShell para repetir la prueba. Las familias de configuración usan el catálogo `data/verification_catalog.json`: el comando solo hace una petición sin payload (o un script NSE de categoría *safe*) e imprime un **veredicto explícito** con la línea que lo justifica.

## Veredictos

| Veredicto | Significado |
| --- | --- |
| `AUSENTE: <cabecera> \| HTTP/1.1 200 OK` | La cabecera no está en la respuesta (se muestra la línea de estado) |
| `DEBIL: <línea>` | Está, pero con un valor débil (`unsafe-inline`, comodín, `max-age=0`, falta `nosniff` o `no-store`) |
| `PRESENTE: <línea>` | Está correctamente: el hallazgo no se reproduce |
| `EXPUESTO: Server: Apache/2.4.49 \| X-Powered-By: PHP/7.4.3` | Cabeceras con versión o tecnología |
| `FALTA Secure,HttpOnly: Set-Cookie: ...` | La cookie carece de esos atributos |
| `CORRECTA: Set-Cookie: ...` | La cookie tiene los atributos esperados |
| `SIN COOKIE` | La respuesta no emite la cookie; repetir en la ruta que la crea |

## Familias cubiertas por el catálogo

| Familia | Comprobación |
| --- | --- |
| `hsts-missing` | `Strict-Transport-Security`; débil con `max-age=0` |
| `csp-missing` / `csp-weak` | `Content-Security-Policy`; débil con `unsafe-inline`, `unsafe-eval` o `*` |
| `clickjacking-protection-missing` | `X-Frame-Options` o `frame-ancestors` en la CSP |
| `x-content-type-options-missing` | `X-Content-Type-Options: nosniff` |
| `referrer-policy-missing`, `permissions-policy-missing` | Presencia de la cabecera |
| `cache-control-weak` | `Cache-Control` con `no-store` |
| `server-version-disclosure` | `Server` con versión, `X-Powered-By`, `X-AspNet-Version` |
| `cookie-*` | `Secure`, `HttpOnly`, `SameSite=Lax/Strict` de la cookie concreta |
| `tls-certificate-*` | `nmap --script ssl-cert` en el puerto (emisor y vigencia) |
| `weak-tls-protocol`, `weak-tls-cipher` | `nmap --script ssl-enum-ciphers` |
| `ssh-weak-*` | `ssh2-enum-algos`, `ssh-hostkey` |
| `ldap-anonymous-access`, `ldap-cleartext` | `ldap-rootdse` |

## Contenido expuesto

| Familia | Firma buscada (solo se muestra la coincidencia) |
| --- | --- |
| `directory-listing` | `Index of /`, `Directory listing`, `[To Parent Directory]` |
| `git-exposure` | `[core]`, `repositoryformatversion`, `ref: refs/heads/` |
| `environment-file-exposure` | nombre de la variable (`APP_KEY`, `DB_PASSWORD`...), nunca su valor |
| `log-file-exposure` | línea de access log, línea con fecha y nivel, o traceback |

El comando pide el recurso y una ruta inexistente del mismo directorio. Imprime `EXPUESTO: <firma> | ruta inexistente de control: HTTP <código>` o `NO EXPUESTO`. Una página comodín que responde 200 a todo no contiene la firma y da `NO EXPUESTO`.

## Remediación y clasificación

`data/finding_guidance.json` fija CWE, impacto y remediación en español por familia. Prevalece sobre textos asignados por CWE genérico o en inglés del motor: por ejemplo, un certificado autofirmado recibe CWE-295 y la instrucción de instalar un certificado de CA, no la de cambiar cifrados. Para hallazgos de Nuclei fuera de la guía se usan la clasificación (CWE, CVSS, CVE), la descripción, la remediación y las referencias de la propia plantilla; la etiqueta `kev` se indica como CISA KEV en la evidencia.

## Resto de familias

- **Inyecciones validadas** (XSS, SQLi, traversal, comandos): repetición de control y prueba con el texto que demuestra el fallo ([DAST_PRECISION.md](DAST_PRECISION.md)).
- **Rutas, logs y listados expuestos**: petición al recurso y a una ruta inexistente de control.
- **Servicios expuestos (Nmap)**: `-sV` en el puerto y el script seguro del servicio (`ldap-rootdse`, `redis-info`, `mysql-info`, `rdp-enum-encryption`, ...).
- **Nuclei**: la plantilla exacta por `-id`; resultados DAST con `-dast` y la URL original.
- **Versiones de componentes**: fragmento exacto con la versión o SHA-1 del archivo ([VERSION_INTELLIGENCE.md](VERSION_INTELLIGENCE.md)).

## Validación

`python -B tools/vuln_lab.py` ejecuta cada comando en PowerShell contra el laboratorio local. Para cabeceras y cookies exige el veredicto del defecto (`AUSENTE`, `DEBIL`, `FALTA`, `EXPUESTO`); no basta con obtener cabeceras.

Los comandos de estado guardados antes de este catálogo se reconstruyen automáticamente al cargar `scan_titan_state.json`.
