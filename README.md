<div align="center">

# 🔎 Hallazgo

**Detecta vulnerabilidades en código open source y documenta cada hallazgo para una divulgación coordinada.**

*Versión beta: lo que encuentra son candidatos que siempre debe revisar una persona antes de reportar.*

[![tests](https://github.com/RodBarrera/hallazgo/actions/workflows/tests.yml/badge.svg)](https://github.com/RodBarrera/hallazgo/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/hallazgo)](https://pypi.org/project/hallazgo/)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![licencia](https://img.shields.io/badge/licencia-Apache--2.0-green)
![estado](https://img.shields.io/badge/estado-beta-yellow)

[Guía para Kali Linux](https://github.com/RodBarrera/hallazgo/blob/main/docs/GUIA_KALI.md) · [Laboratorio](https://github.com/RodBarrera/hallazgo/blob/main/lab/LAB.md) · [Contribuir](https://github.com/RodBarrera/hallazgo/blob/main/CONTRIBUTING.md) · [English](#english)

</div>

---

## ¿Por qué Hallazgo?

Las herramientas de análisis encuentran problemas, pero **documentarlos y coordinar su divulgación**
sigue siendo trabajo manual. Hoy los mantenedores open source reciben una avalancha de reportes
automáticos sin verificar. Un reporte bien hecho, confirmado por una persona y con la información
que el mantenedor necesita, vale más que nunca.

Hallazgo cubre el camino completo:

```mermaid
flowchart LR
    A[Código local<br/>o URL de git] --> B[Detectores<br/>Semgrep · entre archivos<br/>OSV · secretos]
    B --> C[Triage automático<br/>exclusiones · deduplicación · confianza]
    K[Avisos publicados del proyecto<br/>GitHub · OSV · NVD] --> C2
    C --> C2[Cruce con CVE conocidos<br/>ya conocidos · sin antecedentes]
    C2 --> D{Revisión<br/>humana}
    D -- descartar --> X[Descartados]
    D -- confirmar --> E[Caso]
    E --> F[Reporte CVD<br/>Markdown es/en]
    E --> G[Borrador CVE<br/>JSON 5.1]
    E --> H[Seguimiento<br/>plazo de 90 días]
    C --> I[SARIF 2.1.0<br/>CI / Code Scanning]
```

**Ningún hallazgo llega a un reporte sin confirmación humana.** La herramienta propone; quien investiga decide.

## Características

![Triage de Hallazgo en la terminal, sobre DVWA](https://raw.githubusercontent.com/RodBarrera/hallazgo/main/docs/img/triage.png)

- **Triage en la terminal:** una interfaz con la lista de candidatos por prioridad y, al lado, el código en contexto, el alcance y los avisos publicados que podrían coincidir. Confirmas con `c`, descartas con `d`, deshaces con `u` y abres el archivo en tu editor con `e`.
- **Análisis estático (SAST)** con reglas Semgrep propias para Python, PHP, JavaScript/TypeScript, Go y Java, etiquetadas con CWE.
- **Configuración de despliegue (IaC):** Dockerfile, docker-compose y Kubernetes (contenedores privilegiados o como root, socket de Docker, `hostPath`, credenciales escritas, `curl | sh`, RBAC con comodines…), en un cuadro aparte porque rara vez son material para un CVE.
- **Reconoce validaciones:** descarta los flujos en los que el código valida la entrada antes de usarla (`is_numeric`, listas permitidas, `class_exists`, expresiones regulares ancladas, guardias con `exit` o `return`) y los deja a la vista con `hallazgo hallazgos --validados`, con la línea de la validación.
- **Alcanzabilidad:** cada candidato indica si se llega a él desde una entrada pública sin iniciar sesión, solo con sesión, o desde ninguna entrada reconocida. Reconoce archivos PHP, rutas de Flask, FastAPI, Django, Express y controladores de Odoo, y la autenticación por decoradores, middleware, llamadas de verificación y el firewall de GLPI. Muestra el camino, por ejemplo `GET /indirecto → procesar → aquí`, y lo usa para sugerir el vector CVSS.
- **Análisis entre archivos:** sigue la entrada del usuario a través de `include`/`require` en PHP y hasta funciones peligrosas definidas en otro archivo (PHP, Python, JavaScript, Go y Java), incluso cadenas de dos funciones. Cada hallazgo indica dónde se lee la entrada y por qué función pasa.
- **Dependencias (SCA):** consulta [OSV.dev](https://osv.dev) para lockfiles de PyPI, npm y Packagist.
- **Secretos expuestos:** llaves de AWS, tokens de GitHub y Slack, y llaves privadas. El valor siempre se muestra enmascarado.
- **Cruce con CVE ya publicados del proyecto:** consulta GitHub Security Advisories, OSV.dev y NVD, encuentra en el historial de git el commit que corrigió cada aviso, revisa qué archivos cambió y separa los resultados en dos cuadros, *posiblemente ya conocidos* y *sin antecedentes*, para que no reportes algo que ya existe.
- **Aviso de versión desactualizada:** te advierte si analizas un commit distinto al de la rama principal.
- **Escaneo desde URL:** `hallazgo scan https://github.com/org/repo` clona en una carpeta temporal y registra el commit exacto analizado.
- **Triage interactivo:** confirmas o descartas cada candidato, y los descartes se recuerdan.
- **Asistente CVSS 4.0** para calcular la severidad.
- **Reporte CVD** en español o inglés, basado en la norma ISO/IEC 29147.
- **Borrador de registro CVE** en formato JSON 5.1, listo para entregar al CNA.
- **Seguimiento de la divulgación:** estados, timeline, avisos de seguimiento a los 7, 14 y 30 días, y bloqueo de publicación anticipada.
- **SARIF 2.1.0** para GitHub Code Scanning y pipelines de CI.
- **Búsqueda del canal de reporte:** lee `SECURITY.md`, `security.txt` y GitHub Security Advisories.

## Instalación

Requiere Python 3.11 o superior y git, en Linux o macOS. En Kali Linux, Debian o Ubuntu:

```bash
sudo apt install -y pipx git
pipx ensurepath                 # luego abre una terminal nueva
pipx install hallazgo           # instala Hallazgo y Semgrep en un entorno aislado
hallazgo version
```

Para actualizar: `pipx upgrade hallazgo`. Para usar la versión en desarrollo, desde el código:

```bash
git clone https://github.com/RodBarrera/hallazgo.git
cd hallazgo
pipx install .
```

Opcional, para evitar los límites de las APIs al consultar CVE publicados: exporta `GITHUB_TOKEN`
(token de solo lectura de repositorios públicos) y `NVD_API_KEY` ([llave gratuita de NVD](https://nvd.nist.gov/developers/request-an-api-key)).

📘 **Paso a paso completo en Kali con VMware:** [docs/GUIA_KALI.md](https://github.com/RodBarrera/hallazgo/blob/main/docs/GUIA_KALI.md)

## Uso rápido

```bash
mkdir ~/hallazgo-trabajo && cd ~/hallazgo-trabajo
hallazgo init                                        # configuración y aceptación de uso responsable
hallazgo conocidas https://github.com/org/repo       # CVE ya publicados del proyecto
hallazgo scan https://github.com/org/repo            # escanea y cruza con esos CVE (dos cuadros)
hallazgo triage                                      # confirmar (c), descartar (d), saltar (s)
hallazgo cvss HLZ-2026-0001                          # severidad CVSS 4.0
hallazgo editar HLZ-2026-0001 --impacto "..." --reproduccion @pasos.md
hallazgo report HLZ-2026-0001 --out reporte.md       # reporte para el mantenedor
hallazgo cve HLZ-2026-0001 --out cve.json            # borrador de CVE
hallazgo status HLZ-2026-0001 --set reported --via "security@proyecto.org"
hallazgo status                                      # todos los casos y sus plazos
```

Ejemplo de salida de `hallazgo scan` sobre una de las apps de prueba del proyecto (una carpeta local sin repositorio, por eso todo queda en el cuadro 2):

```
╭───────────────────────────────────────── Resultado ──────────────────────────────────────────╮
│ Proyecto: vuln_node  commit: —                                                               │
│ Candidatos: 5   Dependencias con CVE conocido: 0   Descartados por triage: 0                 │
│ Avisos publicados del proyecto: 0   Posiblemente ya conocidos: 0   Sin antecedentes: 5       │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯
Nota: La carpeta no es un repositorio git con remoto 'origin', así que no se consultaron GitHub
ni NVD (solo OSV por paquete, si el proyecto publica uno). Para un cruce completo, escanea la
URL del repositorio.

Cuadro 2 · Sin antecedentes conocidos — no coinciden con ningún aviso publicado; pueden existir
reportes privados aún no divulgados
┏━━━┳━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┓
┃ # ┃ Severidad ┃ Confianza ┃ CWE     ┃ Regla                ┃ Ubicación    ┃
┡━━━╇━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━┩
│ 1 │ high      │ alta      │ CWE-78  │ js-command-injection │ server.js:12 │
│ 2 │ high      │ alta      │ CWE-95  │ js-code-injection    │ server.js:20 │
│ 3 │ high      │ media     │ CWE-89  │ js-sqli-string-query │ server.js:24 │
│ 4 │ medium    │ media     │ CWE-22  │ js-path-traversal    │ server.js:32 │
│ 5 │ medium    │ media     │ CWE-601 │ js-open-redirect     │ server.js:36 │
└───┴───────────┴───────────┴─────────┴──────────────────────┴──────────────┘
```

Al escanear la URL de un repositorio con avisos publicados, aparece además el **cuadro 1, "Posiblemente ya conocidos"**, con el CVE relacionado y el motivo de la coincidencia, por ejemplo: *"la corrección de este aviso modificó este mismo archivo; mismo tipo de falla (CWE-77, CWE-78)"*.

### Comandos

| Comando | Qué hace |
| --- | --- |
| `init` | Crea `hallazgo.toml` y la carpeta `.hallazgo/` en tu espacio de trabajo |
| `scan <carpeta\|URL>` | Ejecuta los detectores, el triage y el cruce con CVE publicados. Opciones: `--ref`, `--keep`, `--sarif`, `--no-osv`, `--no-cruzar`, `--refrescar`, `--sin-entre-archivos`, `--sin-alcance`, `--sin-validaciones`, `--json` |
| `conocidas <URL\|carpeta>` | Resumen y lista de los CVE y avisos ya publicados del proyecto. Opciones: `--desde`, `--cwe`, `--todos`, `--archivos`, `--out avisos.md` |
| `hallazgos` | Muestra los candidatos del último escaneo. Con `--validados`, los flujos descartados por una validación reconocida |
| `triage` | Interfaz de terminal para confirmar o descartar candidatos, con el código en contexto, deshacer, búsqueda y filtros; `--todos` incluye los de confianza baja y `--clasico` vuelve a las preguntas una a una |
| `cvss <ID>` | Asistente CVSS 4.0 |
| `editar <ID>` | Completa el impacto, la reproducción, las versiones y el fabricante |
| `report <ID>` | Reporte CVD en Markdown (`--lang es\|en`) |
| `cve <ID>` | Borrador CVE JSON 5.1 |
| `status [<ID>]` | Tabla de casos, o actualización del estado y el timeline |
| `contacto <carpeta\|URL>` | Busca el canal de reporte de seguridad del proyecto |

## Laboratorio y métricas

El directorio [`lab/`](https://github.com/RodBarrera/hallazgo/blob/main/lab/LAB.md) prepara un laboratorio con aplicaciones vulnerables a propósito
y mide qué detecta Hallazgo y cuánto ruido genera. Línea base de la versión 0.1.0:

| Objetivo | Lenguaje | Candidatos | Observaciones |
| --- | --- | --- | --- |
| Apps de prueba del proyecto | Python, PHP, JS, Go, Java, IaC | 84 | 100 % de las fallas plantadas detectadas (46 en un archivo, 10 entre archivos y 28 de configuración), 0 falsos positivos en los 63 casos seguros. Alcance: 32 de 32 casos correctos en 9 frameworks. Validaciones: 23 de 23 casos seguros descartados y 35 de 35 vulnerables detectados |
| [GLPI](https://github.com/glpi-project/glpi) (v0.6) | PHP | 139 | Bajó de 150: el `class_exists` de `ajax/cable.php` se reconoce como validación y varias conversiones `(int)` como sanitizadores. Alcance: 97 con login, 1 público (`front/css.php`) y 41 sin entrada reconocida; el firewall de GLPI 11 exige sesión por defecto. Escaneo de unos 5 minutos |
| [DVWA](https://github.com/digininja/DVWA) (v0.6) | PHP | 32 | Bajó de 34: ya no marca `exec/impossible.php`, que valida cada octeto con `is_numeric`. Ningún candidato en los archivos `impossible.php`. Alcance: 31 con login y 1 público (`instructions.php`) |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | TypeScript | 24 | Detecta la inyección SQL del login, los `$where` de MongoDB, `eval` y una clave privada embebida |
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | JavaScript | 4 | Todos reales: `eval` y redirección abierta |
| [GoVWA](https://github.com/0c34/govwa) (v0.7) | Go | 6 | Todos reales: la inyección SQL de `sqli2` (la consulta está en otro archivo) y los 5 XSS con `template.HTML`. Alcance: los 6 detrás de `mw.AuthCheck` |
| [java-sec-code](https://github.com/JoyChou93/java-sec-code) (v0.7) | Java | 70 | Comandos, SpEL, deserialización (Shiro, SnakeYAML, ObjectInputStream), JDBC, MyBatis `${}`, SSRF, XXE y redirecciones. Alcance: 61 detrás de Spring Security (`anyRequest().authenticated()`). Falsos positivos conocidos: las variantes "sec" que validan con funciones propias (`SecurityUtil.pathFilter`) o evalúan SpEL con `SimpleEvaluationContext` |
| [kubernetes-goat](https://github.com/madhuakula/kubernetes-goat) (v0.8) | Kubernetes, Dockerfile | 80 | Vulnerable a propósito: `hostPath` a `/` y al socket de Docker, contenedores privilegiados, `hostPID`/`hostNetwork`, RBAC con `"*"` y `cluster-admin` |
| [Online Boutique](https://github.com/GoogleCloudPlatform/microservices-demo) (v0.8) | Kubernetes, Dockerfile | 16 | Manifiestos endurecidos: ninguno en Kubernetes. Los 16 son informativos (imágenes sin `USER` o distroless sin versión) |
| [OWASP WebGoat](https://github.com/WebGoat/WebGoat) (v0.7) | Java | 90 | 27 de código (inyección SQL de las lecciones, SSRF, recorrido de directorios, XXE, deserialización); el resto son secretos de ejemplo de las lecciones |
| [PyGoat](https://github.com/adeyosemanputra/pygoat) | Python | 29 | La mayoría son `debug=True`, que se marcan como informativos |

**Limitaciones conocidas:**

- El análisis entre archivos (v0.4) busca las funciones por nombre: descarta las que tienen el mismo nombre en varias clases, así que no sigue llamadas a métodos polimórficos. En Python y JavaScript no sigue variables globales compartidas entre módulos. En Go no sigue funciones registradas en tablas y llamadas de forma dinámica (como hace go-test-bench).
- El reconocimiento de validaciones mira la función donde está la operación peligrosa: no reconoce validaciones hechas en otra función ni en un validador propio del proyecto (por ejemplo, `$this->validarId($id)`). Una validación que el código hace mal (como `in_array` sin `true` en PHP 7) se toma como válida; revisa la lista con `hallazgo hallazgos --validados`.
- El alcance es una pista, no una prueba. `pública` significa que no se encontró ninguna verificación de sesión, no que se haya comprobado el acceso; revísalo en tu despliegue local antes de reportar. `sin entrada` significa que no se encontró cómo se llega, no que el código sea inalcanzable (por ejemplo, métodos que se llaman de forma dinámica o rutas definidas fuera del código).
- El análisis entre archivos hace el escaneo varias veces más lento en proyectos grandes; se desactiva con `--sin-entre-archivos`.
- No entiende las validaciones dentro de condiciones, como `if (is_numeric($x))`.

## Hoja de ruta

- [x] **Fase 0:** modelo de datos, CLI, detector Semgrep, reporte CVD
- [x] **Fase 1:** OSV, secretos, triage interactivo, SARIF, CVE JSON, escaneo desde URL
- [x] Seguimiento de divulgación y asistente CVSS 4.0 (adelantados de la fase 2)
- [x] Cruce con CVE ya publicados del proyecto (GitHub, OSV, NVD) y aviso de versión desactualizada
- [x] Commits de corrección desde el historial de git y la base global de GitHub; XSS directo e indirecto (v0.3)
- [x] Análisis entre archivos: `include` de PHP y funciones peligrosas en otro archivo (v0.4)
- [x] Alcanzabilidad desde entradas públicas: rutas HTTP, controladores y autenticación (v0.5)
- [x] Reconocer validaciones (`is_numeric`, `class_exists`, listas permitidas, guardias) para bajar los falsos positivos (v0.6)
- [x] Reglas para Go y Java, con análisis entre archivos, alcance (gin, net/http, Spring Security) y validaciones (v0.7)
- [x] Reglas de IaC: Dockerfile, docker-compose y Kubernetes (v0.8)
- [x] Interfaz de triage con Textual (v0.9)
- [x] Publicación en PyPI con Trusted Publishing (v1.0)

## Uso responsable

Hallazgo es una herramienta **defensiva**: solo lee código en tu máquina, no envía tráfico a sistemas
desplegados y no genera exploits.

- Analiza solo código que tienes derecho a revisar.
- Reproduce las fallas únicamente en tu propio entorno, por ejemplo una VM con Docker publicado en `127.0.0.1`.
- Reporta lo que encuentres al mantenedor de forma privada y respeta el plazo de divulgación acordado.
- En Chile, probar una falla contra sistemas de terceros sin autorización puede constituir acceso ilícito (Ley 21.459, modificada por la Ley 21.663).

Referencias: [ISO/IEC 29147](https://www.iso.org/standard/72311.html) · [CERT/CC Guide to Coordinated Vulnerability Disclosure](https://certcc.github.io/CERT-Guide-to-CVD/) · [CVE Program](https://www.cve.org)

## Contribuir

Las contribuciones son bienvenidas, en especial reglas nuevas con sus casos de prueba.
Lee [CONTRIBUTING.md](https://github.com/RodBarrera/hallazgo/blob/main/CONTRIBUTING.md). Para reportar una vulnerabilidad **en Hallazgo**,
sigue [SECURITY.md](https://github.com/RodBarrera/hallazgo/blob/main/SECURITY.md).

## Licencia

[Apache-2.0](https://github.com/RodBarrera/hallazgo/blob/main/LICENSE)

---

## English

**Hallazgo** ("finding" in Spanish) is an open source static analysis tool that detects vulnerabilities
in source code and turns every human-confirmed finding into a coordinated disclosure package:
a maintainer report (ISO/IEC 29147 style, Spanish or English), a CVE JSON 5.1 draft for the CNA,
SARIF output for CI, and a disclosure tracker with a 90-day deadline and follow-up reminders.

Rules cover Python, PHP, JavaScript/TypeScript, Go and Java, plus Dockerfile, docker-compose and Kubernetes
misconfigurations (reported separately). It follows user input across files (PHP includes and functions defined elsewhere) and tells you, for each
finding, whether it is reachable from a public HTTP entry point without logging in (Flask, FastAPI, Django,
Express, Odoo, plain PHP pages, Go routers and Spring), so the most exposed issues come first. Flows where the code validates the input first (`is_numeric`,
allow-lists, anchored regexes, early-exit guards) are set aside and listed with the evidence.

```bash
pipx install hallazgo
hallazgo init && hallazgo scan https://github.com/org/repo && hallazgo triage
```

It is defensive by design: it only reads code on your machine, never sends traffic to deployed systems,
and never generates exploits. It is currently in **beta**: every finding is a candidate that a human must
review before reporting. The CLI is in Spanish; English contributions are welcome.

---

**Autor:** Jorge Barrera Espinoza — Ingeniero en Ciberseguridad
