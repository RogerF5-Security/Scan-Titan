## Unreleased — Consola con objetivo por línea (2026-12-17)

- Consola: con varios objetivos en paralelo, las líneas de módulo (inicio, controles, fin, timeout y error) llevan el host del objetivo (`portal.example.com » modulo recon_surface`); antes parecían duplicadas. Los eventos del monitor también lo indican (`<host> » <modulo> iniciado/finalizado`). El reloj del escaneo arranca antes de la limpieza, así que la marca de tiempo ya no retrocede de 00:00:06 a 00:00:00. Se traducen los textos que quedaban en inglés (`Objetivos cargados`, `Objetivo iniciado`, módulo omitido por política, modo de huella de WhatWeb). Combinado con F-04: `portal.example.com » recon_surface: 3 hallazgo(s) (+2 informativo(s)) en 6.0s`.
- Inventario de herramientas (F-13): ZAP aparecía como `skipped-missing-binary` aunque estuviera instalado, porque el inventario solo buscaba `zap.bat` en el PATH. Ahora usa la misma resolución que el escaneo (PATH y rutas de instalación de Windows).
- Katana y httpx no resolvían el objetivo en redes que bloquean el DNS público (`no address found for host`): usan sus propios resolvedores públicos, así que el crawl devolvía 0 rutas y Nuclei y la fase DAST se quedaban solo con la raíz. Ahora Scan Titan detecta los DNS del sistema, conserva solo los que resuelven el host (consulta A propia, sin dependencias) y se los pasa con `-r`. Si ninguno responde, se mantiene el comportamiento por defecto.
- Katana corre con `-dr` (no sigue redirecciones) y moría en el 302 de la raíz. La redirección del mismo origen que observa el sondeo inicial (por ejemplo `/login/`) se añade como segunda semilla; las de otro host se descartan.
- Nmap: los scripts NSE HTTP que afirman que una ruta es accesible (`http-vuln-cve2010-0738`, consola JBoss sin autenticación) se ignoraban. Ahora se verifican con un GET de solo lectura contra el oráculo soft-404 y el contenido esperado: si la ruta responde como una inexistente se registra como descartada (`recon.nmap_discarded`) y la consola lo explica; si es real se reporta como High con confianza alta y comando de verificación.
- Consola de Nuclei: `Nuclei parseado` separa reportables e informativos y un perfil que termina sin coincidencias se muestra como `[+]`, no como aviso `[!]`.

## 22.6.2 — Detección en SPAs, eficiencia y resiliencia (2026-12-16)

Correcciones derivadas del benchmark contra OWASP Juice Shop (SPA Angular). Las fallas se documentan en `FALLAS_Y_CORRECCIONES_v22.6.1.txt`.

- **F-01 · Crawler ciego ante SPAs:** Katana ahora analiza siempre el JavaScript (`-jc`) y los archivos conocidos (`-kf all`), sin navegador, recuperando los endpoints `/rest` y `/api` embebidos en los bundles. En SPAs detectadas (React/Angular/Vue/Next) se aumenta la profundidad a 3 y se extraen peticiones XHR y formularios (`-xhr`, `-aff`); el navegador headless (`-hl`) es opcional vía `tools.katana.headless` porque requiere Chrome instalado.
- **F-02 · SQLi solo en GET:** el módulo `sqli` prueba inyección por error diferencial en cuerpos POST/JSON (logins y APIs REST), el caso más común en apps reales (`POST /rest/user/login` con `{"email": "' OR 1=1--"}`). Gated por `active_testing.*.json_body_tests`.
- **F-03 · Lógica de laboratorio acoplada:** las huellas y pruebas específicas de OWASP Juice Shop se separan del motor genérico a un perfil de laboratorio desactivado por defecto (`active_testing.lab_profile` o `--lab-profile off|juice-shop|auto`). Por defecto el motor mide capacidad real; un lab detectado con el perfil apagado se registra como reconocimiento, no como hallazgo.
- **F-04 · Conteo incoherente:** el evento `MODULE` separa hallazgos reportables (severidad > Info) de los informativos, de modo que el conteo por módulo cuadra con el resumen global.
- **F-05 / F-06 · Fuerza bruta inútil en catch-all:** el oráculo soft-404 gana `is_catch_all()` (dos rutas aleatorias con cuerpo mutuamente indistinguible). `recon_surface`, `path_discovery` y `unauthenticated_map` recortan el diccionario grande en orígenes catch-all (SPA/router comodín) y lo anotan en `recon.efficiency_notes`, ahorrando los minutos que antes se gastaban probando rutas inexistentes.
- **F-07 · Alcance no aplicado a subprocesos:** nuevo guardia de alcance interno (`scope_guard.ScopeGuard`) valida objetivos y hosts derivados contra una allowlist (host/`.dominio`/CIDR/rango `a-b`, exclusiones con `!`) antes de lanzar nmap, nuclei, ffuf, ZAP, katana o httpx. Configurable con `scope.authorized` o `--scope`; vacío = sin restricción.
- **F-08 · CORS comodín no reportado:** `cors` reporta `Access-Control-Allow-Origin: *` sin credenciales (Low en recursos de API, Info en la landing).
- **F-09 · Escaneo no reanudable:** cada objetivo completado se persiste al instante en `audit_reports/scan_titan_checkpoint.json` (escritura atómica). `--resume` omite los objetivos ya hechos y conserva sus resultados; ante interrupción, cancelación o fallo se emite un reporte **parcial** con los objetivos completados en vez de perderlo todo.

Correcciones adicionales de la verificación en ejecución real (fixture local 127.0.0.1):

- **F-10 · Oráculo de error SQL ciego ante SQLite/Node:** `DB_ERRORS` no reconocía errores de SQLite, Sequelize ni otros ORM de Node. Como OWASP Juice Shop corre sobre Node+Sequelize+SQLite, su error de inyección (`SQLITE_ERROR … syntax error`) no se detectaba ni por GET ni por cuerpo; el benchmark habría reportado 0 SQLi pese a existir. Se añadieron firmas específicas (`SQLITE_ERROR/CONSTRAINT/…`, `SequelizeDatabaseError`, `unrecognized token`, `near "…": syntax error`), de bajo riesgo de falso positivo.
- **F-11 · El validador solo reproducía por GET:** todo hallazgo con método distinto de GET quedaba `INCONCLUSIVE/unsupported_replay`, así que la SQLi en cuerpo JSON de F-02 (POST) nunca se confirmaba y `quality_rules` la excluía del informe (exige `state=CONFIRMED`). Nuevo replay diferencial de cuerpo JSON (control vs payload, con repetición de estabilidad y mismo origen obligatorio); el módulo `sqli` adjunta los metadatos de replay. Ahora la SQLi de login aparece como hallazgo **crítico confirmado**.
- **F-12 · Checkpoint de F-09 inoperante:** el resultado por objetivo contenía objetos `Target` y `Path` no serializables, así que la escritura del checkpoint fallaba siempre y `--resume` no saltaba nada. Se añadió serialización/reconstrucción (dataclasses) con `json.dumps(default=str)`. Verificado: una corrida persiste el objetivo y `--resume` lo detecta y lo salta.
- **F-04 (cierre) · Conteo por módulo en consola:** la línea `[+] módulo: N hallazgo(s)` seguía mostrando el conteo crudo (con informativos); ahora separa reportables de informativos igual que el evento `MODULE`.

Auditoría de herramientas, rendimiento y alcance (mandato de 5 puntos, validada contra Juice Shop local v20.5.0):

- **F-13 · Inventario de herramientas con estado explícito (P1):** el inventario (`tool_inventory.json` / `Tool_Inventory.html`) ya no registra solo `disponible: sí/no`. Clasifica CADA herramienta integrada en `executed` / `failed-with-error` / `skipped-missing-binary` / `disabled-by-policy` / `available-not-run`, incluye Playwright e Impacket (dependencias Python), reconcilia el estado real post-escaneo contra `external_tools_observability.jsonl` (ejecuciones, útiles, fallos) y resume en consola. Ninguna herramienta ausente desaparece en silencio. Nuevo flag `--tool-inventory` para diagnóstico sin red.
- **F-14 · Robustez ante objetivos lentos/caídos (P2):** antes de escanear, `_probe_target_health` sondea la raíz con reintentos escalonados (0→1.5→3→5→8 s) que absorben el arranque en frío de dynos dormidos; si el objetivo no responde de forma fiable (`degraded`/`unreachable`) se emite un AVISO visible en vez de un informe vacío en silencio. `api_spa` reintenta su GET inicial una vez.
- **F-15 · Tope de catch-all proporcional al presupuesto (P2):** el recorte de F-05/F-06 usaba `max_tests_per_module * 0.15`, que con `--full` (50000) dejaba ~7500 rutas basura y además conservaba las primeras entradas del wordlist (p. ej. `/%00.ext1.ext2`) descartando las curadas. Ahora los tres módulos de rutas usan un **tope absoluto** (`CATCH_ALL_PATH_CAP`) y **priorizan rutas curadas/sensibles**. Medido: `recon_surface` pasó de 6+ min (atascado) a ~14 s contra Juice Shop local.
- **F-16 · ffuf sin tope = cuello de botella y DoS (P2/seguridad):** con `--full`, `ffuf_max_words=0` ejecutaba la wordlist completa (1.6M), que no cabe en el timeout y, a 100 req/s, llegó a **tumbar el objetivo (OOM, exit 134)**. Ahora ffuf tiene un **tope absoluto** (`FFUF_FULL_MAX_WORDS`, incluido `--full`) y se **omite por completo en orígenes catch-all** (donde el fuzzing solo genera ruido y carga), detectado por la firma soft-404 de 3 rutas inexistentes.
- **F-18 · Módulos de inyección activa sin techo en --full (P2):** `--full` vaciaba todos los presupuestos por módulo y asignaba `max_tests_per_module` (50000) a cada uno. Como `injection` (LDAP/comando/SSTI) y `waf_resilience` son secuenciales con jitter (0.35-1.0 s/petición), eso implicaba horas (el timeout los cortaba a ~15 y ~10 min dando 0 hallazgos). Nuevo techo absoluto por módulo (`FULL_MODULE_BUDGET_CEILINGS`) aplicado incluso en `--full`: `injection`=600, `waf_resilience`=500, suficiente para cubrir los parámetros reales. No afecta a `sqli`/`xss` (motores primarios).
- **F-17 · Alcance desde scope.txt y separación de mantenimiento (P3):** el guardia interno (F-07) ahora **auto-carga `scope.txt`** del directorio del proyecto o de trabajo (nunca de carpetas padre, para no heredar el alcance de otro engagement), normalizando URLs/puertos a host y conservando CIDR/rangos; registra el origen del alcance al iniciar. Se documenta y mantiene la **exención del mantenimiento** (actualización de plantillas Nuclei y dependencias no pasan por el gate de host, por no ir dirigidas a un objetivo del engagement). `scope.txt` (QUÉ se permite atacar) es independiente de `targets.txt` (QUÉ escanear).

## Unreleased — Motores externos sin cortes prematuros (2026-11-30)

- ZAP: el escaneo dejaba fuentes (`Lato-Regular(n).ttf`), favicons y otros binarios del objetivo en la carpeta Descargas del usuario. La regla DOM XSS (40026) abre cada URL en Firefox headless con el payload en el fragmento (`?name=abc#<img src="random.gif" onerror=alert(...)>`) y Firefox guarda lo que no puede renderizar. Ahora el escaneo activo excluye fuentes, iconos, imágenes, multimedia, documentos y binarios del origen del objetivo (`zap.exclude_static_assets: true`). En ZAP compartido solo se retira esa exclusión al terminar. Como respaldo, al terminar ZAP se mueven a `external reports/zap_browser_downloads_<objetivo>_<fecha>/` los archivos nuevos de Descargas creados durante el escaneo cuyo Zone.Identifier apunta al host del objetivo. Nunca se borran ni se tocan otras descargas; la retención elimina esa carpeta al día siguiente.

- ZAP: el escaneo activo ya no se corta al agotar `active_timeout_seconds` si sigue avanzando; continúa mientras suba el porcentaje o el número de peticiones (`ascan/view/scans`), hasta `active_max_seconds` (3600 s; 7200 en `--full`). Antes se detenía en ~70 % con alertas activas sin probar. Se detiene antes solo si no hay avance durante `progress_timeout_seconds`.
- ZAP: antes del activo se fijan `threads_per_host` (4; ZAP usa 2) y `max_rule_minutes` (8) para que una regla lenta no consuma todo el presupuesto. Si el escaneo se detiene, la cobertura y el registro listan las reglas sin completar.
- Nuclei: segunda pasada DAST tras ZAP solo con las URLs parametrizadas nuevas que descubrieron sus spiders; antes la DAST veía 1 URL en objetivos con pocos enlaces. Las listas temporales de objetivos de Nuclei se eliminan al terminar.
- Reconocimiento: los formularios GET se convierten en URLs con sus parámetros, de modo que los módulos de inyección y Nuclei DAST los prueban.
- Nuclei DAST: el comando de verificación de un resultado de fuzzing usa `-dast` y la URL original (antes cargaba 0 plantillas), y el parámetro afectado se deduce de la URL cuando Nuclei no lo informa.
- Identidad: «Publicly accessible access-log file» (Nuclei) se fusiona con log expuesto y «Server Leaks Version Information» / `X-Powered-By` forman la familia `server-version-disclosure`.
- Laboratorio: con `--with-external` las salidas crudas de los motores quedan en el workspace temporal, no en `audit_reports`.
- Consola: barra de estado fija en la última línea (terminal interactiva), redibujada cada segundo: tiempo de escaneo, objetivos terminados, vulnerabilidades por severidad y, por cada objetivo en curso, la herramienta o módulo con su avance real y el tiempo que lleva. El avance sale de la salida que las herramientas ya producen, sin peticiones extra: Nmap con `--stats-every 10s` (fase, % y tiempo restante), FFUF sin `-s` (rutas probadas, req/s y restante), Nuclei `-stats-json` (%, peticiones, req/s, coincidencias) y ZAP (% y peticiones). El log queda para eventos: inicio y fin de cada perfil, módulo en una línea, vulnerabilidades numeradas `[VULN #n]` en bloque compacto (objetivo, URL, parámetro, payload, evidencia, clasificación, comando de verificación e ID), fin de objetivo con su duración y resumen final. Los comandos completos solo con `--verbose-startup` (siguen en el log de observabilidad). Los latidos solo se imprimen ante hallazgos nuevos; con salida redirigida (archivo, CI) hay una línea de estado cada 30 s. CPU/RAM quedan en el monitor. Se imprime menos que antes.
- Comandos de verificación Nmap: las etiquetas internas (`nmap:service-detection`, `nmap:ssh-version-correlation`) ya no se pasan a `--script` (Nmap abortaba con «did not match a category, filename, or directory»). Se usa `-sV` en el puerto exacto más el script seguro que muestra la respuesta del servicio (`ldap-rootdse`, `redis-info`, `mysql-info`, `rdp-enum-encryption`, `ftp-anon`…); los comandos ya guardados se reconstruyen al cargar el estado.
- Retención: al iniciar cada escaneo se eliminan las salidas crudas de días anteriores (`external reports/`, `ffuf_out_*`, `whatweb_out_*`, `nuclei_targets_*`, `coverage_*` —ya incluido en el JSON del reporte—, sesiones de ZAP, informes formales fechados más allá de los 7 últimos y capturas que ningún hallazgo enlaza) y se recortan los logs de herramientas a 30 días. Se conservan los reportes `<objetivo>_<fecha>.json` del historial, el estado, la inteligencia de recon, la matriz, el Daily y sus exportaciones, y los add-ons de ZAP. Sección `retention` en config y comando `python main.py --cleanup [--dry-run]`. En History la primera ejecución liberaría 1.432 archivos (163 MB). Si `external_reports_dir` apunta fuera del proyecto (por ejemplo, desde `config.local.yaml` a otra auditoría) esa carpeta no se limpia y se avisa.
- Remediación por familia: `data/finding_guidance.json` (37 familias) fija CWE, impacto y remediación específicos en español y prevalece sobre textos asignados por CWE genérico (antes un certificado autofirmado recomendaba cambiar cifrados, LDAP anónimo y Django DEBUG recibían «validar versión afectada» con CWE-1035, y ZAP dejaba remediaciones en inglés). Familias nuevas: algoritmos y clave de host SSH débiles, redirección HTTP→HTTPS no forzada. OWASP 2025 para CWE-298/489/525/527/532/538.
- Nuclei: se usan la clasificación de la plantilla (CWE, CVSS, CVE), descripción, remediación y referencias; la etiqueta `kev` se marca como CISA KEV en la evidencia.
- Contenido expuesto (listados, .git, .env, logs): el comando de verificación imprime `EXPUESTO: <firma>` o `NO EXPUESTO`, comparado con una ruta inexistente; en `.env` solo el nombre de la variable.
- Comandos de verificación: catálogo `data/verification_catalog.json` para cabeceras, cookies, TLS, SSH y LDAP. El comando hace una sola petición sin payload (o un NSE safe) e imprime un veredicto explícito (AUSENTE, DEBIL, PRESENTE, EXPUESTO, FALTA, CORRECTA, SIN COOKIE) con la línea que lo justifica, en vez de volcar todas las cabeceras. Verificado en PowerShell contra rutas protegidas y desprotegidas; el laboratorio exige ahora el veredicto del defecto. Los comandos guardados se reconstruyen al cargar el estado. Documentado en docs/VERIFICATION_COMMANDS.md.
- LDAP: el perfil base de Nmap ejecuta `ldap-rootdse` (seguro, sin credenciales) en los puertos LDAP. Un RootDSE respondido genera «LDAP acepta consultas anonimas (RootDSE sin credenciales)» (Low, con contextos de nombres, SASL obsoletos y el comando `ldap-search` para medir la lectura del directorio) y, si la lista de extensiones no incluye StartTLS (1.3.6.1.4.1.1466.20037) en un puerto sin TLS implícito, «LDAP sin cifrado: StartTLS no anunciado» (Medium). El hallazgo de Nuclei `ldap-anonymous-login-detect` comparte identidad con el primero y su comando de verificación pasa a ser `ldap-rootdse`: la plantilla actual exige StartTLS y no reproduce en servidores que no lo soportan.
- Nmap: `ssl_tls_surface` y `vulners_cvss` usan los servicios abiertos del perfil base (TLS en cualquier puerto, servicios con producto/versión como SSH o MySQL) en lugar de listas fijas, con `--script-timeout`. Si el perfil base no encontró servicios aplicables, se omiten con motivo registrado.

## Unreleased — Versiones v2, reprueba y exportaciones (2026-11-24)

- Versiones: extractores de contenido y hashes SHA-1 de RetireJS sobre el JavaScript servido (p. ej. Next.js en su chunk principal, antes no detectado), source maps del mismo origen (rutas pnpm/yarn y `sourcesContent`) y lockfiles publicados (`package-lock.json` sin dependencias de desarrollo; `yarn.lock` solo para dependencias de ejecución de `package.json`). El nombre de archivo queda como pista de reconocimiento. Versiones de pre-lanzamiento no se comparan con rangos.
- CISA KEV en el catálogo local: un aviso explotado activamente eleva la prioridad del resumen de componente (máximo High) y se cita en evidencia y remediación.
- Comando de verificación de versiones: imprime el fragmento exacto con la versión o el SHA-1 del archivo (antes solo `curl -I`).
- `python main.py --retest <IDs|all|target=...> [--dry-run]`: reprueba determinista de cabeceras, cookies, CORS, redirección abierta, XSS validado, archivos expuestos y versiones. Solo una respuesta concluyente sin la prueba cierra un hallazgo; timeouts, bloqueos y familias sin reprueba quedan INCONCLUSO sin cambiar el estado. Informe `retest_<fecha>.json` y Daily regenerado.
- Exportaciones generadas con el Daily: `Scan_Titan_Findings.xlsx` (resumen, hallazgos y "Por validar"), SARIF 2.1.0 y JSON "Generic Findings Import" de DefectDojo; los dos últimos solo con vulnerabilidades con prueba.
- Laboratorio: 13 vulnerabilidades esperadas (Next.js con avisos), señuelo de constante `version`, modo corregido y verificación de la reprueba (ningún cierre erróneo en modo vulnerable; cierre de todo lo reprobable en modo corregido).

## [22.6.1] - 2026-11-30

Endurecimiento de seguridad: los datos del objetivo ya no pueden escapar de los comandos de reproducción ni del visor Daily.

### Seguridad (2026-11-30)

- Comandos de reproducción PowerShell: `powershell_quote()` escapa también las comillas tipográficas `“ ” „`, que PowerShell trata como comillas dobles; una URL hostil con `”` podía cerrar la cadena y ejecutar comandos al pegar la verificación. Se añade `powershell_literal()` (comillas simples, incluidas `‘ ’ ‚ ‛`) para la reproducción diferencial de inyecciones. Los caracteres de control y saltos de línea se codifican como `%XX`.
- Inteligencia de versiones: el comando de verificación insertaba la URL del componente sin escapar entre comillas dobles (`$(...)` se ejecutaba en PowerShell). Ahora usa `version_replay()` con escapado PowerShell en Windows y `shlex` en Linux, y `--` antes de la URL.
- Cuerpos de petición: `--data` y `--data-urlencode` se sustituyen por `--data-raw` (el formulario se codifica con `urlencode`). Con un payload que empezaba por `@`, `--data` leía un archivo local del analista y enviaba su contenido al objetivo (verificado en PowerShell 7.5).
- Reproducción diferencial: `Select-String ... | Select-Object -ExpandProperty Line`. En pwsh 7 con salida redirigida los `MatchInfo` se imprimían vacíos y la prueba no se veía; el laboratorio pasa de 14/17 a 17/17 comandos en pwsh 7.5.4 sin cambiar el resultado en Windows PowerShell 5.1.
- Método HTTP: solo se emiten métodos `[A-Z]{1,16}`; cualquier otro valor vuelve a `GET`.
- Daily en vivo: los archivos de evidencia e informes auxiliares se sirven con `Content-Security-Policy: sandbox` (origen opaco), de modo que un HTML con marcado del objetivo no puede leer el token de triage ni enviar descartes. Se añaden `X-Frame-Options: DENY` y `Referrer-Policy: no-referrer`.
- `Tool_Inventory.html`: herramienta, fuente y notas se escapan con `html.escape`.
- Copia local (History, con «Versiones v2»): el mismo fallo existía en `version_check_command()`, que concatenaba la URL del componente y el patrón de versión sin escapar, a veces entre comillas simples (con `'`, `’` o `$(...)` el comando pegado ejecutaba código; reproducido en 16/36 casos en PowerShell 5.1 y 7). Ahora escapa la URL con `powershell_quote`/`shlex`, el patrón con `powershell_literal`/`shlex` y antepone `--`. Tres tests de regresión nuevos en `tests/test_security_hardening.py`.
- Pruebas: `tests/test_security_hardening.py` (13 casos de regresión). Laboratorio `tools/vuln_lab.py`: 12/12, 0 falsos positivos, 17/17 comandos.

## [22.6.0] - 2026-11-24

Precisión de detección, Daily histórico y web informativa. Notas completas en [docs/releases/v22.6.0.md](docs/releases/v22.6.0.md).

### Web informativa, README y comandos del Daily (2026-11-24)

- Web pública reescrita como sitio informativo: qué hace, pipeline en seis etapas, control de falsos positivos, Daily Report con galería por pestañas y ampliación de capturas, motores y módulos, instalación, salidas y límites. Se retiran las secciones de llamada a la comunidad y de proyectos futuros.
- README reorganizado con el funcionamiento por etapas, criterios de precisión, Daily histórico y comandos de verificación; capturas nuevas en `assets/daily/` generadas con datos ficticios (`*.example`, 198.51.100.0/24).
- Daily: en inyecciones confirmadas el comando de verificación conserva la prueba literal (`Select-String`) y ya no se rotula como "pendiente de validación"; las alertas históricas sin validación mantienen la comparación control/prueba.

### Daily histórico y comparativo (2026-11-24)

- Daily: pestañas Evolución (vigentes por severidad, nuevas/resueltas con cambio neto, registro por fecha con variación y detalle de qué apareció y qué se resolvió, tendencia y variación por objetivo, mapa de calor objetivo × fecha, antigüedad y reincidencia; periodos 7/30/90 días o todo), Comparar fechas (dos fechas cualesquiera: vigentes, nuevas, resueltas y persistentes por severidad y objetivo) y Vulnerabilidades (catálogo agrupado por tipo con objetivos, casos, prueba y tendencia). Logo de Scan Titan embebido (PNG reducido, sin dependencias externas).
- Histórico fiable (`daily_history.py`): cada fecha usa el último escaneo de cada objetivo (un objetivo no escaneado no cuenta como resuelto), conserva el último estado observado cuando el objetivo no responde HTTP, recalcula la identidad canónica y aplica las reglas de calidad a reportes antiguos.
- Identidad: las cookies se identifican por servicio y nombre de cookie, no por la URL donde el crawler las vio; elimina la rotación falsa de nuevas/resueltas entre escaneos.

### Cobertura medida, identidad estable y Daily por pestañas (2026-11-23)

- Laboratorio de verdad base `tools/vuln_lab.py` (solo 127.0.0.1): aplicación con 12 vulnerabilidades reales, controles negativos (misma funcionalidad segura) y señuelos de falso positivo (catch-all, WAF 403); ejecuta el pipeline completo aislado, mide cobertura y falsos positivos y ejecuta cada `manual_command` en PowerShell comprobando la prueba. Resultado: 12/12, 0 falsos positivos, 17/17 comandos reproducen la prueba (antes 5/11).
- Rutas: `path_discovery` prueba primero ~90 rutas de alto valor (`.env`, `.git`, backups, actuator, phpinfo, swagger...) y luego entradas con marcadores sensibles; antes la wordlist alfabética de 1,6 M líneas se truncaba al presupuesto y esas rutas no se probaban. Se descartan líneas basura de listas públicas.
- Listados de directorio: detección genérica (Apache, Nginx, IIS, Python, Tomcat) en directorios descubiertos y comunes, con firma de índice y oráculo soft-404.
- Redirección abierta: módulo nuevo `open_redirect` con control del mismo sitio, host externo único, `Location`/`Refresh`/meta refresh y repetición 2/2.
- XSS: si el payload del detector no corresponde al contexto (atributo reflejado como texto), el validador prueba payloads por contexto y confirma solo con un elemento ejecutable parseado y repetido.
- CORS: también sobre endpoints de API descubiertos (incluido JavaScript) con origen único por ejecución; `*` con credenciales pasa a Low (los navegadores lo rechazan).
- Cabeceras: CSP ausente y similares ya no se tratan como inyecciones (antes se ocultaban como candidatos por su CWE-79).
- Identidad y deduplicación: familias canónicas en español/inglés, sin acentos ni mojibake, con título antes que evidencia; vulners agrupado por producto CPE y resumen de versiones estable ante actualizaciones del catálogo; migración del estado que fusiona duplicados conservando la observación más reciente y guarda `rule_id` y `legacy_ids`. ZAP se decodifica UTF-8/cp1252 (antes "Exploraci�n").
- OWASP 2025: el CWE del hallazgo prevalece sobre etiquetas persistidas (CWE-601 → A01, no A04) y se añadieron CWE frecuentes.
- Comandos de verificación: Nmap relanza el script NSE exacto en su puerto; Nuclei usa `host:puerto` y `-pt` en plantillas de red; rutas/logs/listados incluyen una ruta inexistente de control; las inyecciones imprimen estado, líneas con la prueba y tiempo en lugar de solo guardar archivos.
- Daily: plantilla única `daily_report.py` (sustituye la plantilla en línea y dos capas de parches) con pestañas Resumen, Hallazgos, Por validar, Objetivos, Tendencias, Cobertura y Reconocimiento; estadísticas por severidad, calidad de evidencia, categoría, motor, OWASP, antigüedad, reincidencia y altas/cierres; tabla ordenable y filtrable, detalle en `<dialog>` con copia del comando, tema claro/oscuro, móvil y CSP estricta.
- Publicación: `tools/leak_gate.py` bloquea hosts de clientes (de `targets.txt`, nombres en `audit_reports` y `config/leak_denylist.local.txt`), claves, tokens, rutas de usuario y correos antes de publicar.

### Control de falsos positivos (2026-11-20)

- Rutas: oraculo soft-404 compartido (`modules/soft_not_found.py`) por origen, directorio padre y extension; compara estado, redireccion y cuerpo normalizado (sin reflejos de la ruta ni tokens volatiles). Antes habia una sola linea base sin extension y comparada solo por titulo, por lo que SPA catch-all, paginas de debug 404 y bloqueos WAF 403 por extension se reportaban como rutas.
- Rutas: un hallazgo exige contenido probatorio en el cuerpo (`.env`, `.git`, claves, actuator, phpinfo, listado). Un 401/403 o un nombre "sensible" sin contenido queda en recon; manifiestos de dependencias/API como Low. El bypass 403 tambien debe distinguirse de una ruta inexistente.
- Logs expuestos: se exige estructura real de log (access/error log de Apache/Nginx, Laravel/Monolog, log4j/logging ISO, traceback completo o listado con `.log`) y respuesta distinta de ruta inexistente; antes bastaba la palabra `error` o `warning` en una respuesta 200 (7 High falsos por objetivo con SPA). Ahora tambien se detectan logs reales sin esas palabras.
- Versiones: un hallazgo por componente y version con todos los avisos (IDs, desglose por severidad, referencias) en lugar de uno por CVE; severidad limitada a Medium por ser correlacion de version sin validacion funcional.
- Calidad (retroactivo sobre estado y Daily, quedan en "Por validar"): avisos por CVE sustituidos por el resumen, logs/rutas antiguos sin prueba de contenido, `http-slowloris-check` "probablemente vulnerable", `http-vuln-cve2011-3192`, CVE inferidos por version con `nmap:vulners`, y reglas activas de ZAP sin evidencia en la respuesta ni confianza alta. La regla de calidad ya lee `last_evidence` de los registros de estado.
- Candidatos: lo excluido por calidad en un escaneo nuevo se guarda en el estado (Daily, "Por validar") en lugar de descartarse; no entra en reportes, totales de consola ni captura de evidencias. La cobertura registra `quality_candidates`.
- Ciclo de vida: en escaneos parciales, un hallazgo ausente pasa a NOT_SEEN si todos los modulos/herramientas que lo produjeron terminaron completos (sin timeout ni error); antes cualquier timeout lo mantenia ACTIVE indefinidamente (52 de 60 ejecuciones recientes eran parciales). La cobertura registra `completed_sources`.
- Pruebas: `tests/test_false_positive_controls.py` y validacion en loopback `tools/validate_false_positives.py` (SPA catch-all, debug 404, WAF por extension y archivos reales).

## Unreleased — Potencia de motores externos (2026-11-20)

- ZAP: alertas paginadas por riesgo (High→Info) y tope por defecto 2000; antes el tope de 250 se llenaba con instancias pasivas/informativas y descartaba las alertas del escaneo activo (IDs mas altos).
- ZAP: escaneo activo sobre todo el contexto del origen; antes solo atacaba el subarbol de la URL objetivo (p. ej. `/app/login`), dejando `/api` y rutas hermanas sin cobertura activa.
- ZAP: AJAX Spider (Firefox headless, limite de tiempo) e importacion de definiciones OpenAPI/GraphQL descubiertas por `api_dast`.
- Nmap: superficie TCP ampliada (1-1024 + ~150 puertos de bases de datos, brokers, Docker/Kubernetes, Java y administracion); `-p-` con `--min-rate` en `--full`; deteccion de version completa (sin `--version-light`); `--script-timeout`.
- Nmap: scripts seguros adicionales (NFS, Redis, Memcached, MongoDB, CouchDB, rsync, RDP) y clasificador `service_exposure.py` con firmas exactas NSE (VNC sin auth, X11 abierto, Redis/Mongo/Couch sin auth, FTP anonimo escribible, RDP sin NLA, proxy abierto, metodos HTTP riesgosos, NTLM info, clave TLS comprometida, Docker API).
- Nmap: perfil `udp_services` (DNS recursivo, SNMP `public`, IPMI, NTP, IKE, NetBIOS, UPnP); estado `unavailable` explicito si faltan privilegios de captura.
- Nmap: `vulners` solo en su perfil dedicado `--version-all` (evita CVE duplicados con dos titulos).
- SSH: Terrapin CVE-2023-48795 por algoritmos negociados y ausencia de strict kex; SSHv1; correlacion de version OpenSSH (CVE-2024-6387 con builds corregidos Ubuntu/Debian, CVE-2025-26466, CVE-2018-15473) con confianza reducida si hay sufijo de proveedor.
- Nuclei: perfil `network_services_scan` (plantillas network/javascript/ssl contra cada `host:puerto` abierto de Nmap, tambien en hosts sin HTTP) y `dast_scan` (`-dast` sobre URLs con parametros, una por ruta y conjunto de parametros).
- Nuclei: `javascript/cves` en `cve_scan`; `severity`, `retries` y `request_timeout_seconds` de config.yaml ahora se aplican; exclusion de `brute` cuando `allow_bruteforce=false`; actualizacion de plantillas si superan `templates_max_age_days`.
- Pruebas: `tests/test_engine_power.py` y validacion real en loopback `tools/validate_engine_power.py`.
- Telemetria: el heartbeat de un submodulo (p. ej. `xss_reflected`) se atribuye al modulo padre activo de su objetivo; antes creaba filas fantasma y desplazaba el modulo y su progreso en el monitor.
- FFUF: se registran `ffuf_raw_results` y `ffuf_results_truncated` cuando los resultados superan `MAX_FFUF_RECON_HITS`; antes el recorte era silencioso.
- Suite de pruebas en verde (236): tests alineados con contratos vigentes (SSRF diferencial con control, CVSS localizado, topes de recon de 10000, perfiles multiples de Nmap/Nuclei con listas `-l`, `ScanLimits` real); la comprobacion del exportador privado se omite de forma explicita solo en el workspace privado.

## Unreleased — DAST precision and analyst triage

- Independent baseline replay for internal and external XSS, SQLi and traversal alerts; retain inconclusive results outside confirmed findings.
- Replace generic ODBC/database keyword evidence with repeatable explicit SQL error signatures; paired boolean and time controls.
- Bounded same-origin JavaScript/source-map reconnaissance with redacted credential candidates in Daily.
- Endpoint-scoped discard/restore decisions persisted by the local Daily viewer, import/export and browser fallback.
- Preserve historical unvalidated alerts for revalidation instead of labelling every alert validated.

# Changelog de Scan Titan

Este archivo registra los cambios funcionales verificables de cada version.

Las versiones `21.3.2` y `21.3.3` documentan iteraciones locales verificadas que se consolidaron en `22.0.0`; no se publicaron como tags independientes.

## [22.5.0] - 2026-11-05

- Daily: grafica inicial de hallazgos vigentes, con selector independiente de observaciones diarias.
- Catalogo local con rangos de RetireJS, avisos oficiales de PHP y Apache, y ciclos de soporte de endoflife.date.
- Auditoria de componentes con version exacta en headers, JS, WhatWeb/Wappy y Nmap; hallazgos separados del recon.
- Actualizacion semanal acotada, cache offline, hashes y referencias; distincion entre EOL, correlacion de version y validacion funcional.

## [22.4.1] - 2026-10-23

- Resultados de rutas compartidos por objetivo; FFUF prueba entradas aun pendientes y registra ahorro de peticiones.
- Dos objetivos HTTP simultaneos con 20 solicitudes globales y herramientas externas serializadas.
- Nuclei sin limite total por defecto, con corte por ausencia de progreso y parser de estadisticas fragmentadas.
- Perfiles Nuclei de vulnerabilidades/CVE antes del conservador; menos URLs semilla en modo normal.
- Nmap evita repetir `http-slowloris-check` cuando el perfil base lo cubrio correctamente.
- Telemetria por objetivo y correccion de parametros descubiertos en auditoria de roles.

## [22.4.0] - 2026-10-23

- Wrappers asincronos y acotados para Katana y httpx de ProjectDiscovery.
- Rutas y tecnologias de recon filtradas al origen exacto y disponibles antes de las pruebas web.
- Deteccion del conflicto con el comando `httpx` del paquete Python en Windows.
- Salida y cobertura de cada herramienta en la observabilidad existente, sin promover recon a vulnerabilidades.
- Guia de validacion manual basica con sqlmap y XSSer, sin automatizar pruebas intrusivas.

## Actualizaciones del monitor - 2026-10-16

- Monitor modernizado con CustomTkinter, iconos vectoriales, tarjetas y distribucion adaptable con desplazamiento.
- Graficas en tiempo real de actividad HTTP interna y CPU/RAM del arbol de Scan Titan; distribucion de severidades.
- Historial acotado por ejecucion, deduplicacion de muestras y reinicio del calculo de ritmo al cambiar de contexto; indicadores de telemetria antigua y reportes anteriores.
- Tablas con seleccion y desplazamiento persistentes, detalle por fila y navegacion lateral adaptativa.
- Deteccion de carpeta compatible con paquetes actuales y copias antiguas con archivos en la raiz.

## [22.3.0] - 2026-10-02

- FTP/SMB: evidencia de acceso anonimo a directorios/recursos, servidor/SO y autenticacion.
- SMB NSE: MS17-010, protocolos y firma; alternativa nativa SMB1 sin Impacket.
- IDOR por propietario; RCE con dos pruebas aritmeticas y SSRF con respuesta controlada.
- Correccion de parametros duplicados y falsos positivos de autenticacion por HTTP 200.
- Pipeline para objetivos sin HTTP; cobertura parcial explicita y procesos acotados.
- Configuracion y limites documentados en docs/SERVICE_ACCESS.md.

## [22.2.0] - 2026-09-29

- SessionManager con identidades aisladas, login multipaso/CSRF, extraccion de tokens, renovacion y comprobacion de identidad/MFA.
- Nuevos auditores de roles/IDOR, XSS almacenado validado en Chromium, rafagas concurrentes de 20–64 operaciones, WebSockets y revocacion tras logout.
- SSH NSE: metodos de autenticacion, algoritmos ofrecidos y claves; contrasta configuracion efectiva sin basarse solo en banners.
- Nuclei: perfiles acotados, menos repeticion de semillas, vigilancia de progreso, parser de estadisticas/JSONL parcial y logs completos.
- ZAP: contexto propio, paginacion/checkpoints, recuperacion de alertas ante fallos, tiempos por etapa y daemon con estado/log separado.
- Cobertura en reportes TXT/JSON y evidencia separada; un scan incompleto conserva el estado de hallazgos historicos no observados.
- Documentacion de los 55 puntos, configuracion de ejemplo y pruebas locales positivas/negativas con motores externos reales.

## [22.1.1] - 2026-09-21

- El cargador cuenta solo entradas reales y unicas, aplica el limite despues de deduplicar y deja de generar relleno hasta 10 000.
- XSS utiliza una sola wordlist canonica (`wordlists/xss.txt`); se retira `xss_payloads.txt` porque sus 297 entradas ya estaban incluidas en ella.
- El arranque oculta por defecto los conteos de wordlists y la configuracion de red, politica y ZAP; `--verbose-startup` permite consultarlos.
- Se agregan pruebas de regresion para conteo exacto, limite tras deduplicacion, XSS unico y modo de arranque optativo.

## [22.1.0] - 2026-09-18

### Estabilidad y observabilidad

- Las pruebas inteligentes usan pools concurrentes acotados y timeouts estrictos por prueba y por modulo; un timeout se registra y no bloquea la ejecucion global.
- Se elimina el modulo de site map y se sustituye por un filtro concurrente que entrega rutas crudas del mismo origen con estado HTTP 200 o 403.
- La telemetria agrega CPU, RAM, E/S y numero de procesos del proceso principal y todos sus hijos mediante `psutil`, tanto en CLI como en el monitor grafico.

### Evidencia y publicacion

- Los artefactos crudos de Nmap, Nuclei, OWASP ZAP y wafw00f se centralizan en el directorio externo configurado.
- La presentacion publica incorpora un emblema original, flujo interactivo para charlas tecnicas y ejemplos alineados con el filtro de rutas 200/403.

### Validacion

- Se agregan regresiones para aislamiento de timeouts, cancelacion limpia, filtro de rutas, arbol de procesos, enrutamiento de salidas externas y contrato de la web publica.

## [22.0.1] - 2026-09-09

### Cobertura de herramientas externas

- Nuclei aplica resolucion de sistema, deshabilita el abandono temprano por errores del host y sigue redirecciones del mismo origen en todos sus perfiles.
- Los endpoints reales reunidos por reconocimiento y FFUF se normalizan, deduplican, limitan y entregan a Nuclei mediante una lista reproducible.
- El perfil rapido incorpora severidad informativa y plantillas de headers, misconfiguraciones, exposiciones y tecnologia; los tres perfiles conservan evidencia JSONL.
- La observabilidad distingue cero coincidencias, abandono del host, ausencia de plantillas, errores de salida y errores de parser.
- Nmap fusiona rangos para eliminar puertos duplicados y el perfil Vulners usa deteccion exhaustiva de versiones para mejorar la obtencion de producto, version y CPE.
- FFUF mide varias rutas inexistentes y combina tamano, palabras, lineas y destino de redireccion para suprimir respuestas soft-404/catch-all.
- Subfinder deriva el dominio registrable del objetivo y SSRF documenta explicitamente cuando no existen parametros candidatos.

### Validacion

- Se agregan regresiones para perfiles y JSONL de Nuclei, clasificacion de errores, semillas del mismo origen, puertos Nmap, dominio base, soft-404 de FFUF y omision observable de SSRF.

## [22.0.0] - 2026-09-09

### Identidad y comunidad

- La documentacion deja de depender de una campaña o actividad puntual y presenta Scan Titan como proyecto comunitario global.
- Se incorpora la extension complementaria Scan Titan para Google Chrome al README, manual y presentacion publica.
- Se formaliza este changelog con la trazabilidad de las iteraciones previas.

### Motor

- Se consolidan los presupuestos adaptativos de LFI y XSS, el descarte previo por reflexion y el cortacircuito ante bloqueos WAF equivalentes.
- La telemetria y la matriz de reconocimiento conservan la razon de cada corte adaptativo.

### Versionado

- Motor, paquete, dashboard, fallback, banner y documentacion avanzan juntos a `22.0.0`.
- Se agrega una fuente de version legible por herramientas y una prueba automatizada de consistencia.

### Justificacion del salto mayor

- `22.0.0` conserva la continuidad desde `21.3.3` y representa un cambio conjunto de posicionamiento, ecosistema y politica de ejecucion; usar v2 o v3 seria una regresion numerica.

## [21.3.3] - 2026-09-08

### Motor adaptativo WAF

- Nuevo cortacircuito compartido para LFI y XSS basado en codigo HTTP, tamano, tipo de contenido, huella normalizada, cabeceras y marcadores de bloqueo.
- Seis respuestas WAF equivalentes detienen el modulo antes de consumir el resto del presupuesto.
- Ocho respuestas negativas equivalentes detienen solamente el endpoint/parametro afectado; los demas candidatos conservan cobertura.
- Las firmas eliminan payloads reflejados e identificadores dinamicos antes de comparar el cuerpo, evitando que un Ray ID o Incident ID diferente oculte una pagina de bloqueo repetida.
- La concurrencia de LFI/XSS se limita a ocho trabajadores para reducir solicitudes que ya estaban en vuelo al activarse el cortacircuito.
- Los umbrales son configurables mediante `adaptive_waf_block_threshold` y `adaptive_plateau_threshold`.
- La razon del corte se conserva en telemetria, contexto de reconocimiento y la nueva columna `Cortes Adaptativos`.

### Validacion

- Regresiones para WAF repetido en XSS y LFI, pagina estable equivalente al control, proveedor WAF y limites de solicitudes en vuelo.

## [21.3.2] - 2026-09-08

### Rendimiento

- LFI deja de completar 10,000 combinaciones ciegas en el perfil zero-touch. Prioriza parametros observados relacionados con archivos y rutas; si no existen, usa una muestra de alta senal.
- XSS incorpora dos etapas: marcador inocuo de reflexion y escalamiento de payloads solo sobre entradas reflejadas.
- El presupuesto zero-touch queda limitado a 1,200 pruebas para LFI, 1,200 para XSS y 240 para `client_side`.
- LFI y XSS tienen un limite de 45 minutos por modulo; `client_side`, 20 minutos. El modo `--full` conserva sus limites exhaustivos y sin timeout duro.
- `client_side` reutiliza el resultado del modulo XSS y evita repetir una segunda corrida reflejada de hasta 10,000 payloads.
- Los casos de prueba se distribuyen round-robin entre parametros para impedir que el primer parametro consuma todo el presupuesto.

### Calidad y observabilidad

- LFI registra modo, entradas, pruebas planeadas, pruebas terminadas y hallazgos en el contexto de reconocimiento.
- XSS registra entradas evaluadas, entradas reflejadas, payloads enviados, pruebas terminadas y hallazgos.
- Se agregaron regresiones para descarte XSS sin reflexion, escalamiento XSS reflejado, fallback LFI de alta senal y presupuestos zero-touch/deep.

### Compatibilidad

- Se mantienen los esquemas de runtime y reportes existentes.
- Las ejecuciones ya iniciadas conservan el codigo cargado en memoria; deben finalizarse y reiniciarse para usar esta version.

## [21.3.1] - 2026-09-07

### Observabilidad

- Los modulos asincronos usan un grupo fijo de hasta 20 trabajadores en lugar de crear una tarea por payload.
- La telemetria informa solicitudes terminadas, activas, en espera y tiempo desde la ultima respuesta.
- El monitor marca como desactualizado un estado `running` sin actividad reciente y resuelve correctamente la carpeta de runtime de cada copia.
- La finalizacion ordenada interrumpe colas y pausas pendientes antes de generar los reportes disponibles.

[22.1.1]: https://github.com/RogerF5-Security/Scan-Titan/releases/tag/v22.1.1
[22.1.0]: https://github.com/RogerF5-Security/Scan-Titan/releases/tag/v22.1.0
[22.0.1]: https://github.com/RogerF5-Security/Scan-Titan/releases/tag/v22.0.1
[22.0.0]: https://github.com/RogerF5-Security/Scan-Titan/releases/tag/v22.0.0
