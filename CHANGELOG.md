# Cambios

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

## 0.1.0 — 2026-12-13

- Prototipo inicial: detectores Semgrep, OSV (dependencias) y secretos; triage; CVSS 4.0;
  reporte CVD; borrador CVE JSON 5.1; SARIF; seguimiento de divulgación; escaneo desde URL.
