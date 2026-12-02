# Versiones vulnerables y soporte

`python main.py` ejecuta `component_versions` despues de las herramientas externas. Los hallazgos usan el flujo normal de vulnerabilidades: consola, TXT/JSON diarios, estado local y Daily. No se atribuye un CVE solo porque un producto sea antiguo.

## Fuentes del catalogo local

Archivo: `data/version_catalog.json`. Cada fuente incluye URL, fecha de descarga y SHA-256 del JSON normalizado.

- [RetireJS](https://github.com/RetireJS/retire.js/blob/master/repository/jsrepository-v4.json): rangos de versiones afectadas de librerias JavaScript, identificadores y referencias. Fuente bajo Apache-2.0; atribucion y licencia en `data/catalog_licenses/`.
- [PHP](https://api.github.com/repos/php/php-src/security-advisories?per_page=100): avisos publicos del proyecto, con rangos y versiones corregidas por rama. La paginacion no se trunca silenciosamente.
- [Apache HTTP Server](https://httpd.apache.org/security/vulnerabilities-httpd.json): avisos oficiales en formato CVE 4/5. Se respetan los rangos y las versiones exactas publicadas; no se infieren rangos ausentes ni cambios de estado no soportados.
- [endoflife.date](https://endoflife.date/docs/api): ciclos de PHP, Python, Django, Node.js, OpenSSL, Apache, nginx, Tomcat, jQuery y .NET. Datos bajo MIT; se conserva la licencia. Para PHP, [politica oficial de soporte](https://www.php.net/supported-versions.php).

No es una copia completa de NVD ni una garantia de cobertura universal. Nmap/Vulners y Nuclei siguen aportando sus propios avisos al pipeline existente. La ausencia de coincidencia en este catalogo no demuestra que una version sea segura.

- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): catalogo de vulnerabilidades explotadas activamente. Se guarda solo el CVE, la fecha de alta y el uso en ransomware. Un aviso presente en KEV eleva la prioridad del hallazgo (hasta High); nunca a Critical, porque la coincidencia de version no demuestra la ruta vulnerable.

## Deteccion de versiones (v2)

Ademas de los marcadores explicitos (`jQuery v3.4.1`, `Server: nginx/1.18.0`), el motor usa los extractores publicados por RetireJS sobre el contenido servido:

| Fuente | Que se lee | Uso |
| --- | --- | --- |
| Contenido del JavaScript | Patrones de RetireJS dentro del archivo, por ejemplo el chunk principal de Next.js (`window.__NEXT_DATA__ ... version="13.4.1"`) | Hallazgo |
| Hash del archivo | SHA-1 exacto del archivo servido contra los hashes de RetireJS | Hallazgo |
| Source maps del mismo origen | Rutas de pnpm/yarn con version (`node_modules/.pnpm/next@13.4.1/...`) y codigo embebido en `sourcesContent` | Hallazgo |
| Lockfiles publicados | `package-lock.json` (sin dependencias de desarrollo) y `yarn.lock` solo para dependencias de ejecucion declaradas en `package.json` | Hallazgo |
| Nombre o ruta del archivo | `jquery-3.4.1.min.js` | Solo pista de reconocimiento (`component_hints`) |

Controles contra falsos positivos:

- El nombre de un archivo no basta: un archivo renombrado o parcheado engañaria a la correlacion.
- Un lockfile solo cuenta si el cuerpo es un lockfile valido; una pagina comodin o un 404 con codigo 200 no produce nada.
- Versiones de pre-lanzamiento o de proveedor (`14.0.0-canary.5`, sufijos de distribucion) no se comparan con rangos.
- Una constante de la aplicacion llamada `version` no es una libreria: solo cuentan los patrones especificos de cada libreria.
- El comando de verificacion imprime el fragmento exacto que contiene la version (o el SHA-1 del archivo).

## Evidencia y precision

Se recopilan marcadores explicitos de headers y servicios; versiones estructuradas de WhatWeb/Wappy; nombres de scripts versionados y comentarios de librerias JS. Se leen como maximo 12 scripts del mismo origen, sin ejecutar su contenido ni visitar CDN externos. La informacion detectada sin version precisa permanece en reconocimiento.

- `Software sin soporte de seguridad`: la rama observada supero su fecha de soporte upstream; puede existir soporte extendido o de una distribucion que debe verificarse.
- `Componente con aviso de seguridad`: version numerica exacta dentro de un rango publicado. Se reporta como correlacion por version, no como explotacion confirmada. Las extensiones, modulos, plataforma y configuracion indicados por el aviso pueden ser requisitos adicionales.
- Los sufijos de paquetes (por ejemplo Ubuntu/Debian) no se eliminan para atribuir CVE: requieren comprobar la revision del proveedor y posibles backports.
- CVSS se etiqueta como estimado por severidad del aviso, no como puntuacion medida del activo.

Los hallazgos incluyen version, fuente, rango o entrada afectada, referencia, recomendacion, comando de comprobacion e identificador estable. El Daily los presenta como candidatos a validar, separados del reconocimiento.

## Actualizacion

Por defecto se revisan fuentes cada 7 dias, una sola vez por ejecucion, con TLS, hasta 3 descargas simultaneas, 12 segundos por peticion y 35 segundos globales. Una fuente fallida no reemplaza su cache previa. Se descargan catalogos publicos; no se envian objetivos ni inventarios.

Forzar actualizacion sin escanear objetivos:

```text
python src/scan_titan/version_intelligence.py
```

`version_intelligence.enabled`, `auto_update` y `refresh_days` se configuran en `config/config.yaml`. Con `auto_update: false`, la correlacion sigue funcionando con la base local.

## Conteos del Daily

`Vigentes al corte` cuenta los registros ACTIVE de `scan_titan_state.json`. `Observados por dia` cuenta lo encontrado en los reportes de cada dia. Por ejemplo, 12 observaciones del dia pueden coexistir con 82 hallazgos vigentes acumulados; no son 70 hallazgos perdidos. No se reconstruye un historial de vigentes que no haya sido registrado.
