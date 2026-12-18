# Cambios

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
