# Cambios

## 1.0.1 — 2026-12-23

- El estado **beta** se muestra junto a la versión: en `hallazgo version` («Hallazgo 1.0.1 (beta)»), en el
  título del triage, en el pie de los reportes y en el README (además del clasificador
  «Development Status :: 4 - Beta» de PyPI). Se cambia en un solo lugar: `__estado__` en
  `src/hallazgo/__init__.py`.
- Documentación: la guía de Kali (`docs/GUIA_KALI.md`) quedó pensada para quienes usan Hallazgo: instala desde PyPI,
  descarga las apps de prueba y el laboratorio con `git clone`, y ya no incluye los pasos para publicar el
  proyecto, que solo sirven a quien lo mantiene (están en `docs/PUBLICAR.md` y `CONTRIBUTING.md`).
  `lab/setup_lab.sh` instala Hallazgo desde PyPI solo si aún no está instalado.
- El workflow `publicar` usa las versiones de las acciones de artefactos que corren con Node.js 24.

## 1.0.0 — 2026-12-23

- **Publicado en PyPI**: `pipx install hallazgo` y `pipx upgrade hallazgo`.
- Nuevo workflow `publicar` (`.github/workflows/publish.yml`) con Trusted Publishing: al subir una
  etiqueta `vX.Y.Z` corre los tests en Python 3.11, 3.12 y 3.13, construye el paquete, verifica que la
  etiqueta coincida con la versión, espera tu aprobación y publica en PyPI con atestaciones (PEP 740).
  Después crea la release de GitHub con los archivos y las notas de este CHANGELOG. A mano, publica en
  TestPyPI para probar. No hay tokens de PyPI guardados en ningún lado.
- La versión se define en un solo lugar (`src/hallazgo/__init__.py`).
- Metadatos completos para PyPI: clasificadores, enlaces al repositorio, a la guía, a los cambios y a la
  política de seguridad, y licencia según PEP 639.
- El README usa enlaces absolutos y una captura PNG, para que se vea igual en PyPI que en GitHub.
- Nueva guía: [docs/PUBLICAR.md](https://github.com/RodBarrera/hallazgo/blob/main/docs/PUBLICAR.md).
- Con esto se completa la hoja de ruta inicial.

## 0.9.0 — 2026-12-23

- Nuevo: **interfaz de triage en la terminal** (`tui.py`, con Textual). `hallazgo triage` la abre por
  defecto; `hallazgo triage --clasico` mantiene las preguntas una a una, y se usa sola si la terminal no
  es interactiva.
  - A la izquierda, la lista de candidatos en orden de prioridad (código antes que IaC, sin avisos
    publicados, alcanzable sin login, más severo); a la derecha, el detalle: descripción, CWE, el código
    con 8 líneas de contexto y la línea marcada, alcance con su camino, avisos que podrían coincidir,
    notas y cómo corregirlo.
  - Teclas: `c` confirmar (crea el caso), `d` descartar con motivo, `s` siguiente pendiente, `u`
    deshacer, `e` abrir el archivo en `$EDITOR` en la línea del hallazgo, `/` buscar, `t` confianza
    baja, `i` IaC, `r` resueltos en sesiones anteriores, `o` orden (prioridad, archivo o regla).
  - Cada decisión se guarda al momento en `.hallazgo/`, igual que antes; deshacer borra el caso o el
    descarte.
- Las operaciones del triage (`triage_ops.py`) son las mismas en los dos modos; el almacén aprendió a
  deshacer descartes y borrar un caso recién creado.
- Nueva dependencia: `textual`.

## 0.8.0 — 2026-12-23

- Nuevo: **reglas de configuración de despliegue (IaC)**, que aparecen en un cuadro aparte,
  «Configuración de despliegue (IaC)», y al final del triage. Cada una lleva una nota: solo son material
  para un CVE si son la configuración oficial que el proyecto publica (su imagen, chart o manifiesto
  de instalación) y dejan expuesto a quien la usa tal cual.
  - **Dockerfile** (`rules/docker.yml`): imagen final que corre como root (mira solo la última etapa y
    acepta imágenes `nonroot`), credenciales en `ENV`/`ARG`, `curl … | sh`, `ADD` desde una URL sin
    `--checksum`, TLS desactivado al construir (`curl -k`, `--trusted-host`, `strict-ssl false`…),
    `chmod 777` e imagen base sin versión. Reconoce `Dockerfile.prod`, `docker/Dockerfile.dev`,
    `*.dockerfile` y `Containerfile`.
  - **docker-compose**: `privileged`, capacidades peligrosas, red/procesos del anfitrión, el socket de
    Docker montado y credenciales predeterminadas en `environment`.
  - **Kubernetes** (`rules/kubernetes.yml`): contenedores privilegiados, escalada de privilegios,
    root explícito, `hostNetwork`/`hostPID`/`hostIPC`, `hostPath` a rutas sensibles (`/`, `/etc`,
    el socket de Docker…), capacidades peligrosas, credenciales en `env`, objetos `Secret` con valores
    en el repositorio, imágenes `latest`, RBAC con `"*"` y asignaciones de `cluster-admin`. Solo mira
    YAML con `apiVersion` y `kind`, así que no confunde la configuración de CI u otros YAML.
- Los valores de ejemplo (`${DB_PASSWORD}`, `GOOGLE_API_KEY_VAL`, `changeme`, `/run/secrets/…`) no se
  marcan como credenciales.
- Las marcas de los fixtures pueden ir en su propia línea («# VULN» se aplica a la línea siguiente),
  porque Dockerfile no admite comentarios al final de una instrucción.
- Medido: kubernetes-goat (80 hallazgos de configuración, vulnerable a propósito), Online Boutique de
  Google (16, todos de severidad informativa: imágenes distroless sin versión y sin `USER`) y DVWA (2:
  las contraseñas predeterminadas de su `compose.yml`).

## 0.7.0 — 2026-12-23

- Nuevo: **reglas para Go** (`rules/go.yml`): inyección SQL (también sqlx y gorm), inyección de comandos
  con `sh -c` o programa elegido por el usuario, recorrido de directorios, SSRF, XSS reflejado,
  redirección abierta, inyección de plantillas y TLS sin verificar. Fuentes de net/http, gin, echo,
  fiber, chi, gorilla/mux y httprouter, con tipos (`*http.Request`, `*gin.Context`) para no confundir
  `c.Query()` de gin con `db.Query()`. Las sentencias preparadas (`stmt.QueryRow(id)`) no se marcan.
- Nuevo: **reglas para Java** (`rules/java.yml`): inyección SQL (JDBC, JdbcTemplate, JPA, Hibernate),
  MyBatis con `${}` (en anotaciones y en mappers XML), inyección de comandos, recorrido de directorios,
  SSRF, XSS (Servlets y controladores REST que devuelven HTML), redirección abierta, inyección de
  expresiones (SpEL, OGNL, MVEL, ScriptEngine, Groovy), inyección LDAP, deserialización insegura
  (ObjectInputStream, XMLDecoder, XStream, SnakeYAML), XXE y certificados TLS aceptados sin
  verificar. Fuentes de Servlets y de controladores Spring (con o sin `@RequestParam`) y JAX-RS.
- El **análisis entre archivos** sigue funciones y métodos en Go y Java. En Java solo cuenta las
  llamadas sin receptor, con `this`, con el nombre de la clase o sobre una variable de esa clase, para
  no confundir un método propio llamado `setHeader` con `response.setHeader`.
- **Alcance** en Go: rutas de net/http (incluido `"GET /ruta"` de Go 1.22), gin, echo, chi, fiber,
  gorilla/mux y httprouter; middleware de autenticación en la ruta (`AuthCheck(handler)`), en el
  router (`r.Use(Auth())`) o en el grupo (`r.Group("/admin", Auth())`). En Java: controladores Spring
  (prefijo de la clase incluido), JAX-RS, Servlets (`@WebServlet`) y filtros; `@PreAuthorize`,
  `@Secured`, `@RolesAllowed`, `@PermitAll`, y la configuración de **Spring Security**
  (`anyRequest().authenticated()` con sus rutas `permitAll()`).
- **Validaciones** en Go: `if _, err := strconv.Atoi(x); err != nil { return }`, expresiones regulares
  ancladas (`regexp.MustCompile(\`^…$\`)`), mapas y listas literales (`if _, ok := permitidos[x]; !ok`,
  `slices.Contains`). En Java: `String.matches`, `Pattern.matcher(x).matches()`,
  `StringUtils.isNumeric`, `PERMITIDOS.contains(x)`.
- Medido en apps vulnerables a propósito: GoVWA (6 candidatos: la inyección SQL entre archivos y los 5
  XSS con `template.HTML`), java-sec-code (70) y WebGoat (90).
- Corregido: el análisis entre archivos tomaba `else if (…) {` como la declaración de una función.

## 0.6.0 — 2026-12-23

- Nuevo: **reconoce validaciones** de la entrada (`validation.py`), activado por defecto. Un flujo se
  descarta cuando todos los datos que llegan a la operación peligrosa quedaron validados antes:
  - dentro de un `if` cuya condición los valida (sin `||`), en el `else` de una condición negada, o
    después de una **guardia** que corta la ejecución (`exit`, `die`, `return`, `throw`, `abort(400)`);
  - o calculados solo a partir de datos validados (como la IP armada con cuatro octetos de
    `dvwa/exec/impossible.php`).
  - La validación se anula si la variable se vuelve a asignar antes del uso, si la guardia está
    comentada, si solo termina en algunos casos, o si está en otra función.
  - Validaciones reconocidas. PHP: `is_numeric`, `is_int`, `ctype_digit`, `ctype_alnum`,
    `class_exists`, `method_exists`, `in_array` y `array_key_exists` (con una lista que no venga de la
    petición), `filter_var` de enteros, decimales, booleanos o IP, y `preg_match` con una expresión
    anclada sin comodines. Python: `isdigit()`, `isalnum()`, `isinstance(x, int)`, `x in PERMITIDOS`,
    `re.fullmatch`. JavaScript: `Number.isInteger`, `/^…$/.test(x)`, `PERMITIDOS.includes(x)`,
    `validator.isInt` y similares. No cuentan `FILTER_VALIDATE_EMAIL` ni `FILTER_VALIDATE_URL`, porque
    dejan pasar comillas o `javascript:`.
- Los descartados no desaparecen: `hallazgo hallazgos --validados` los lista con la validación
  encontrada y su línea. Opción `validaciones` en `hallazgo.toml` y `--sin-validaciones` en `scan`.
- Las reglas reconocen las conversiones a número como sanitizadores: `(int)`, `intval`, `floatval`
  en PHP; `int()` y `float()` en Python; `parseInt`, `Number` y `parseFloat` en JavaScript.
- Corregido: si el mismo código aparecía en dos líneas de un archivo, el triage dejaba solo una (la
  huella no distinguía la línea). Ahora cada aparición es un candidato distinto y las huellas
  anteriores no cambian.
- Medido: DVWA, de 34 a 32 candidatos (se van los 2 falsos positivos de `exec/impossible.php`); GLPI,
  de 150 a 139 (el `class_exists` de `ajax/cable.php` y varias conversiones `(int)`).
- Nuevas apps de prueba en `tests/fixtures_validaciones/` (PHP, Python y JavaScript): 15 casos
  seguros y 27 vulnerables, varios de ellos trampas que parecen validados y no lo están.

## 0.5.0 — 2026-12-23

- Nuevo: **alcanzabilidad desde entradas públicas** (`reach.py`), activada por defecto. Cada candidato
  indica si se llega a él **sin iniciar sesión** (`pública`), **con sesión** (`con login`) o si ninguna
  entrada reconocida llega a ese código (`sin entrada`).
  - *Entradas que reconoce:* archivos PHP que se abren directo desde el navegador (y los que estos
    incluyen), rutas de Flask, FastAPI, Django (`urls.py`, funciones y vistas de clase), Express
    (manejadores en línea o en otro archivo) y controladores de Odoo (`auth='public'`/`'user'`).
  - *Autenticación:* decoradores (`@login_required`, `@jwt_required`…), `Depends(get_current_user)`,
    mixins de Django, middleware de Express, llamadas como `require_login()`, `Session::check…()` o
    `dvwaPageStartup(array('authenticated'))`, y el firewall central de GLPI 11, que exige sesión por
    defecto salvo una lista de rutas `no_check`.
  - *Camino:* sigue las llamadas entre funciones (nombres únicos, hasta 6 niveles) y muestra el camino,
    por ejemplo `GET /indirecto → indirecto → procesar → aquí`.
  - Excluye los scripts de consola (carpetas `bin/`, `cli/`, `scripts/`, `tools/` o con verificación de
    `PHP_SAPI`).
- Columna **Alcance** en `scan` y en `hallazgos`, resumen en el panel de resultado, y orden con lo
  público primero dentro de cada severidad. El `triage` muestra la entrada, el camino y la evidencia.
- El asistente `cvss` propone `AV:N` y `PR:N` (pública) o `PR:L` (con login) según el alcance.
- El reporte CVD agrega la fila **Acceso** y el SARIF la propiedad `reach`.
- Opción `alcance` en `hallazgo.toml` y `--sin-alcance` en `scan`. Toma pocos segundos (GLPI: 6 s).
- Medido: DVWA, 33 de 34 candidatos con login y 1 público (`instructions.php`, que en efecto no pide
  sesión); GLPI, 105 con login, 1 público (`front/css.php`, marcado `no_check` por el firewall) y 44 sin
  entrada reconocida (métodos de clases que se llaman de forma dinámica).
- Nuevas apps de prueba en `tests/fixtures_alcance/` (Flask, FastAPI, Django, Express, PHP y Odoo) con
  21 casos marcados.

## 0.4.0 — 2026-12-23

- Nuevo: **análisis entre archivos** (`detectors/interfile.py`), activado por defecto.
  - *Archivos incluidos (PHP):* arma una versión virtual de cada archivo con sus `include`/`require`
    reemplazados por el contenido incluido (también rutas con variables, como `"source/{$nivel}.php"`,
    probando cada opción), la analiza y traduce cada resultado al archivo y la línea originales,
    indicando dónde se lee la entrada.
  - *Funciones peligrosas en otro archivo (PHP, Python, JavaScript):* detecta las funciones cuyo
    parámetro llega a una operación peligrosa y busca en todo el proyecto las llamadas a esas funciones
    con datos del usuario. Sigue cadenas de hasta dos funciones. Solo usa funciones con nombre único en
    el proyecto, para no confundir métodos homónimos de distintas clases.
- Medido en DVWA: de 22 a 34 candidatos. Ahora detecta la inclusión de archivos de `fi` y el XSS de
  `xss_r`, `brute`, `sqli` y `csp`; ninguno en los archivos `impossible.php`.
- Opción `entre_archivos` en `hallazgo.toml` y `--sin-entre-archivos` en `scan`. Hace el escaneo más
  lento (DVWA: de 2 s a 29 s; GLPI: unos 4 minutos más).
- Nuevas apps de prueba en `tests/fixtures/entre_archivos/` (PHP, Python y Node.js) con fallas entre
  archivos y sus casos seguros.

## 0.3.0 — 2026-12-18

- Nuevo: el cruce con vulnerabilidades conocidas busca en el **historial de git** los commits cuyo mensaje
  menciona cada GHSA o CVE (por ejemplo, "Merge pull request from GHSA-…"). Descarga solo commits y
  árboles, sin el contenido de los archivos, y lo guarda en `.hallazgo/cache/git/`. Excluye menciones
  que no son correcciones ("not applicable", reversiones, notas de versión con muchos IDs).
- Nuevo: con `GITHUB_TOKEN`, completa los avisos GHSA sin commit o sin CWE usando la base global de GitHub.
- `hallazgo conocidas` ahora muestra un resumen (cobertura de commits y CWE, avisos por año, tipos de falla
  más frecuentes) y una línea por aviso. Opciones nuevas: `--desde`, `--cwe`, `--todos`, `--out`,
  `--sin-historial`. `--archivos` ya no necesita clonar el código.
- Reglas PHP de XSS separadas en dos: **directo** (la entrada llega al `echo` sin pasar por funciones,
  confianza media) e **indirecto** (pasa por funciones intermedias, confianza baja, oculto por defecto
  en el triage). Se reconocen funciones de escape propias de cada framework (`htmlescape`, `s()`, `e()`,
  `esc_html`, `json_encode`…). Medido en GLPI: de 156 candidatos de XSS a 1 de confianza media.
- El triage, ante dos reglas en la misma línea, conserva la de mayor severidad y confianza.
- Opción `historial_git` en `hallazgo.toml` y `--sin-historial` en `scan` y `conocidas`.

## 0.2.0 — 2026-12-18

- Nuevo: cruce con vulnerabilidades ya publicadas del propio proyecto (GitHub Security Advisories,
  OSV.dev por commit y por paquete, NVD). Los resultados de `scan` se separan en dos cuadros:
  *Posiblemente ya conocidos* (nivel probable o posible, con el motivo) y *Sin antecedentes conocidos*.
- Nuevo comando `hallazgo conocidas <URL|carpeta>` para revisar el historial de CVE antes de escanear.
- Nuevas opciones de `scan`: `--no-cruzar` y `--refrescar` (caché de 24 h en `.hallazgo/cache/`).
- Aviso de versión desactualizada cuando el commit analizado no es el de la rama principal.
- Aviso de "cruce incompleto" cuando una fuente no responde.
- El triage muestra primero los candidatos sin antecedentes y, para los demás, el aviso relacionado.
- El cruce funciona al escanear una subcarpeta de un repositorio (por ejemplo, un módulo de Odoo).
- SARIF incluye las coincidencias en `properties.knownMatches`.
- Soporte de `GITHUB_TOKEN` y `NVD_API_KEY` para evitar los límites de las APIs.
- Corrección: dentro de un repositorio git, Semgrep omitía por defecto carpetas como `tests/`, incluso
  cuando se pedía analizarlas. Ahora Hallazgo aplica solo sus propias exclusiones (`hallazgo.toml`).

## 0.1.0 — 2026-12-13

- Prototipo inicial: detectores Semgrep, OSV (dependencias) y secretos; triage; CVSS 4.0;
  reporte CVD; borrador CVE JSON 5.1; SARIF; seguimiento de divulgación; escaneo desde URL.
