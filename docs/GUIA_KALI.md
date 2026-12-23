# Guía paso a paso: Hallazgo en Kali Linux (VMware)

Esta guía lleva desde una máquina virtual nueva hasta un caso de divulgación documentado, pasando por un
laboratorio para medir la herramienta antes de usarla en proyectos reales. Cada paso indica qué deberías
ver si todo salió bien.

Funciona igual en Debian, Ubuntu o macOS: solo cambian el paso 1 y la forma de instalar `pipx`.

**Tiempo estimado:** 30 a 45 minutos la primera vez.

### Mapa de carpetas

La guía usa dos carpetas. Mantenerlas separadas evita mezclar tus casos reales, que pueden contener
detalles de fallas aún no divulgadas, con el material de práctica.

| Carpeta | Qué contiene | Se crea en |
| --- | --- | --- |
| `~/hallazgo-trabajo` | Tus escaneos y casos reales (`.hallazgo/`, `hallazgo.toml`) | Paso 4 |
| `~/hallazgo-lab` | Las apps de prueba, los proyectos del laboratorio y los resultados de las mediciones | Paso 5 |

`~` es tu carpeta personal (en Kali, `/home/kali`).

| Paso | Qué haces |
| --- | --- |
| 1 | Preparar la máquina virtual |
| 2 | Instalar las dependencias del sistema |
| 3 | Instalar Hallazgo |
| 4 | Crear tu espacio de trabajo |
| 5 | Primer escaneo |
| 6 | Ciclo completo de un caso |
| 7 | Montar y medir el laboratorio |
| 8 | Reproducir una falla en Docker (opcional) |
| 9 | Analizar un proyecto real y cruzarlo con sus CVE publicados |
| 10 | Actualizar o desinstalar |
| — | Solución de problemas |

---

## 1. Preparar la máquina virtual

1. Descarga la imagen de Kali para VMware desde [kali.org/get-kali](https://www.kali.org/get-kali/#kali-virtual-machines) y ábrela en VMware (archivo `.vmx`).
2. Antes de encenderla, ajusta la configuración en *VM → Settings*:

   | Ajuste | Valor recomendado | Motivo |
   | --- | --- | --- |
   | Memory | 4 GB o más | Semgrep usa bastante memoria en repos grandes |
   | Processors | 2 o más | Semgrep analiza archivos en paralelo |
   | Hard Disk | 40 GB o más | Los repos del laboratorio ocupan varios GB |
   | Network Adapter | NAT | Necesitas internet para instalar, clonar repos y consultar CVE publicados |

3. Enciende la VM e inicia sesión. Las imágenes oficiales usan el usuario `kali` y la contraseña `kali`. Cámbiala con `passwd`.
4. Actualiza el sistema y reinicia:

   ```bash
   sudo apt update && sudo apt full-upgrade -y
   sudo reboot
   ```

5. Toma un snapshot llamado **"Kali limpio"** (*VM → Snapshot → Take Snapshot*). Si algo se rompe, vuelves a este punto.

---

## 2. Instalar las dependencias del sistema

Kali protege el Python del sistema, y `pip install` directo falla con el error
`externally-managed-environment`. Por eso se usa `pipx`, que instala cada herramienta en su propio entorno.

```bash
sudo apt install -y pipx git jq
pipx ensurepath
```

**Cierra la terminal y abre una nueva** para que se cargue el nuevo `PATH`.

---

## 3. Instalar Hallazgo

```bash
pipx install hallazgo
```

La primera vez tarda uno o dos minutos, porque también descarga Semgrep.

```bash
hallazgo version
hallazgo --help
```

✅ Deberías ver `Hallazgo` seguido del número de versión y la lista de comandos: `init`, `scan`,
`hallazgos`, `triage`, `cvss`, `editar`, `report`, `cve`, `status`, `conocidas` y `contacto`.

---

## 4. Crear tu espacio de trabajo

Hallazgo guarda escaneos y casos en la carpeta donde lo ejecutas, dentro de `.hallazgo/`. Usa siempre la
misma carpeta para tus casos reales:

```bash
mkdir -p ~/hallazgo-trabajo && cd ~/hallazgo-trabajo
hallazgo init
```

Lee el aviso de uso responsable y responde `s`.

Abre la configuración y escribe tu nombre en `credito`. Así aparecerá en los reportes y en los borradores de CVE:

```bash
nano hallazgo.toml
```

```toml
[general]
idioma = "es"
plazo_divulgacion = 90
credito = "Tu nombre"
```

Puedes agregar tu organización entre paréntesis, si quieres que figure en los créditos. Guarda con
`Ctrl+O` y `Enter`, y sal con `Ctrl+X`.

---

## 5. Primer escaneo

El repositorio de Hallazgo trae apps de prueba con fallas plantadas a propósito, cada una con su versión
segura al lado. Descárgalo en la carpeta del laboratorio:

```bash
git clone --depth 1 https://github.com/RodBarrera/hallazgo.git ~/hallazgo-lab/hallazgo
```

Escanéalas desde tu espacio de trabajo:

```bash
cd ~/hallazgo-trabajo
hallazgo scan ~/hallazgo-lab/hallazgo/tests/fixtures
```

✅ Deberías ver un resumen con unos **60 candidatos** en Python, PHP, JavaScript, Go y Java (10 de ellos
entre archivos), unos **28 de configuración (IaC)** y una tabla como esta. Los números pueden variar un
poco entre versiones.

```
┏━━━┳━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┓
┃ # ┃ Severidad ┃ Confianza ┃ CWE     ┃ Alcance ┃ Regla                ┃ Ubicación    ┃
┡━━━╇━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━┩
│ 1 │ high      │ alta      │ CWE-78  │ pública │ js-command-injection │ server.js:12 │
│ 2 │ high      │ alta      │ CWE-95  │ pública │ js-code-injection    │ server.js:20 │
...
```

Antes de mostrar el resultado, Hallazgo consulta las vulnerabilidades ya publicadas del proyecto (en este
caso, del propio Hallazgo). Como no tiene ninguna, todos los candidatos aparecerán en el cuadro
**"Sin antecedentes conocidos"**. Es lo esperado: el cruce con vulnerabilidades publicadas se explica en el
paso 9.

Sin internet, agrega `--no-osv --no-cruzar` para no hacer consultas en línea.

### Cómo leer el resultado

- **Detectado por el análisis entre archivos:** la entrada se lee en un archivo y llega a una operación
  peligrosa en otro, por un `include` de PHP o a través de una función definida en otro archivo. En el
  triage verás dónde se lee la entrada y por qué función pasa. Este análisis hace el escaneo más lento;
  para un resultado rápido, agrega `--sin-entre-archivos`.
- **Alcance:** cómo se llega a cada candidato. `pública` es una ruta o página que no pide iniciar sesión;
  `con login`, una entrada que exige sesión; `sin entrada`, que no se encontró ninguna entrada que llegue
  a ese código. Dentro de cada severidad, lo público aparece primero, porque es lo más grave. Es una
  pista: confírmala en tu despliegue local antes de reportar. Para omitirla, agrega `--sin-alcance`.
- **Validados en el código:** flujos que Hallazgo descartó porque el código valida la entrada antes de
  usarla (por ejemplo, `if (!is_numeric($id)) exit;`). Para verlos, con la validación encontrada y su
  línea: `hallazgo hallazgos --validados`. Si alguna no te convence, repite el escaneo con
  `--sin-validaciones` y revísala en el triage.
- **Configuración de despliegue (IaC):** Dockerfile, docker-compose y Kubernetes salen en un cuadro
  aparte. Casi nunca son material para un CVE: lo son solo si es la configuración oficial que el proyecto
  publica (su imagen en Docker Hub, su chart de Helm, el manifiesto de instalación de la documentación) y
  deja expuesto a quien la usa tal cual. Si es un ejemplo o un entorno de desarrollo, repórtalo al
  proyecto como una mejora, no como una vulnerabilidad.

Para ver de nuevo el último resultado: `hallazgo hallazgos`

---

## 6. Ciclo completo de un caso

Este paso recorre todo el proceso con una de las fallas plantadas. Es lo mismo que harás con un hallazgo real.

### 6.1 Revisar candidatos

```bash
hallazgo triage
```

Se abre una interfaz en la terminal. A la izquierda está la lista de candidatos, en orden de prioridad:
primero el código alcanzable sin iniciar sesión y sin avisos publicados, al final la configuración (IaC).
A la derecha está el detalle del seleccionado: descripción, CWE, el código con 8 líneas de contexto, el
alcance, los avisos publicados que podrían coincidir y cómo corregirlo. Muévete con las flechas.

| Tecla | Acción |
| --- | --- |
| `c` | Confirmar: la falla es real y se crea un caso |
| `d` | Descartar: es un falso positivo; te pide un motivo y no vuelve a preguntar por él |
| `s` | Saltar al siguiente pendiente |
| `u` | Deshacer la última confirmación o descarte |
| `e` | Abrir el archivo en tu editor, en la línea del hallazgo (usa `$EDITOR`, o nano) |
| `/` | Buscar por regla, título, ruta o CWE |
| `t` | Mostrar u ocultar los de confianza baja |
| `i` | Mostrar u ocultar la configuración (IaC) |
| `r` | Mostrar también lo que resolviste en sesiones anteriores |
| `o` | Cambiar el orden: prioridad, archivo o regla |
| `q` | Salir (lo decidido ya quedó guardado). Si estás escribiendo un motivo o una búsqueda, primero `Esc` |

Confirma uno con `c`. ✅ Deberías ver el aviso `Caso HLZ-<año>-0001 creado` y una ✔ verde en la fila.
El número cambia según el año y la cantidad de casos que tengas. En los ejemplos que siguen, reemplaza
`HLZ-2026-0001` por el tuyo.

El código con contexto y la tecla `e` necesitan el proyecto en el disco: si escaneaste una URL, repite con
`hallazgo scan URL --keep ~/hallazgo-lab/proyecto`. Si prefieres responder una pregunta por candidato,
usa `hallazgo triage --clasico`.

### 6.2 Calcular la severidad (CVSS 4.0)

```bash
hallazgo cvss HLZ-2026-0001
```

El asistente pregunta cada métrica base y propone valores según el alcance. Por ejemplo, para una
inyección de comandos en una ruta web sin autenticación:
`AV=N, AC=L, AT=N, PR=N, UI=N, VC=H, VI=H, VA=H, SC=N, SI=N, SA=N`.

✅ Deberías ver el vector y el puntaje, por ejemplo `9.3 (Critical)`.

### 6.3 Completar el reporte

```bash
hallazgo editar HLZ-2026-0001 \
  --impacto "Un atacante sin autenticación ejecuta comandos con los privilegios del servidor." \
  --afectadas "<= 1.0.0" \
  --corregida "1.0.1" \
  --fabricante "Lab"
```

Para textos largos, como los pasos de reproducción, escríbelos en un archivo y pásalo con `@`:

```bash
nano pasos.md
hallazgo editar HLZ-2026-0001 --reproduccion @pasos.md
```

Los pasos para reproducir deben confirmar la falla en un entorno local. No incluyas un exploit armado.

### 6.4 Generar el reporte y el borrador de CVE

```bash
hallazgo report HLZ-2026-0001 --out reporte.md             # en español
hallazgo report HLZ-2026-0001 --lang en --out report.md    # en inglés
hallazgo cve HLZ-2026-0001 --out cve-borrador.json
```

Para leer el reporte en la terminal: `less reporte.md`, o ábrelo con Mousepad.

### 6.5 Registrar el envío y hacer seguimiento

Cuando envíes el reporte al mantenedor, registra la fecha y el canal:

```bash
hallazgo status HLZ-2026-0001 --set reported --via "security@proyecto.org" --nota "Enviado por correo"
```

Más adelante, actualiza el estado según avance el caso:

```bash
hallazgo status HLZ-2026-0001 --set acknowledged --nota "Respondieron y confirmaron"
hallazgo status HLZ-2026-0001 --set fixed --nota "Corregido en 1.0.1"
hallazgo status HLZ-2026-0001 --set cve_assigned --cve CVE-2027-12345
hallazgo status HLZ-2026-0001 --set published
```

Para ver todos tus casos, los días que faltan para la divulgación y los avisos de seguimiento:

```bash
hallazgo status
```

Hallazgo no te deja marcar un caso como `published` antes de la fecha acordada si no hay parche.
Si tienes una razón válida, usa `--force` junto con `--nota` para dejar registrado el motivo.

Como este caso era de práctica, puedes borrarlo después: los casos son archivos en
`~/hallazgo-trabajo/.hallazgo/cases/`.

---

## 7. Montar y medir el laboratorio

El laboratorio descarga el código de aplicaciones vulnerables a propósito. Sirve para medir cuántas
fallas detecta Hallazgo y cuánto ruido genera, antes de usarlo en proyectos reales. Los scripts vienen en
el repositorio que descargaste en el paso 5:

```bash
bash ~/hallazgo-lab/hallazgo/lab/setup_lab.sh
```

El script pide tu contraseña de `sudo`, instala Hallazgo si aún no lo está y clona en
`~/hallazgo-lab/objetivos`: DVWA (PHP), PyGoat (Python), NodeGoat (Node.js), Juice Shop (TypeScript) y
las apps de prueba. Al final ejecuta `hallazgo init` en `~/hallazgo-lab/trabajo`: responde `s`.

Ahora mide:

```bash
cd ~/hallazgo-lab/trabajo
bash ~/hallazgo-lab/hallazgo/lab/medir.sh
```

✅ Deberías ver una tabla con una fila por objetivo y las columnas *Candidatos*, *Conf.alta*,
*Deps c/CVE* y *Seg.* (segundos que tardó). La columna *Deps c/CVE* depende de lo que responda OSV.dev
ese día. Los resultados JSON y SARIF quedan en `~/hallazgo-lab/resultados/<fecha>/`.

Para revisar un objetivo en detalle:

```bash
hallazgo scan ~/hallazgo-lab/objetivos/dvwa
hallazgo triage
```

**Qué observar en DVWA:** cada módulo tiene los niveles `low`, `medium`, `high` e `impossible`.
`impossible.php` es la versión segura, así que todo lo que Hallazgo marque ahí es un falso positivo.

Estos proyectos son vulnerables a propósito y sus fallas ya son conocidas: **no se reportan como CVE**.

Toma un snapshot llamado **"Laboratorio listo"**.

---

## 8. Reproducir una falla en Docker (opcional)

Para confirmar un candidato, levanta la aplicación **dentro de tu VM** y pruébala ahí.

```bash
sudo apt install -y docker.io
sudo systemctl enable --now docker
sudo docker run --rm -d -p 127.0.0.1:8080:80 --name dvwa vulnerables/web-dvwa
```

1. Abre Firefox en Kali y entra a `http://127.0.0.1:8080`.
2. Inicia sesión con `admin` / `password`.
3. Haz clic en **Create / Reset Database** y vuelve a iniciar sesión.
4. En **DVWA Security**, elige el nivel `low` y prueba el módulo que corresponda al candidato.

Cuando termines:

```bash
sudo docker stop dvwa
```

Publica los puertos siempre en `127.0.0.1`, como en el ejemplo. Así la app vulnerable no queda
expuesta a la red de tu equipo ni a tu red local.

---

## 9. Analizar un proyecto real

Hallazgo analiza cualquier código que tengas en una carpeta, no solo proyectos de GitHub. Una URL de
git (GitHub, GitLab, Codeberg u otro servidor) es un atajo para que lo descargue por ti. Si el
código viene en un zip o un `.tar.gz`, descomprímelo en `~/hallazgo-lab/reales` y escanea esa carpeta.

### 9.1 (Recomendado) Llaves para consultar vulnerabilidades publicadas

Antes de mostrarte los resultados, Hallazgo consulta las vulnerabilidades ya publicadas del proyecto
en GitHub, OSV.dev y NVD. Sin llaves funciona igual, pero GitHub y NVD limitan mucho las consultas
anónimas. Con llaves gratuitas evitas el mensaje "Cruce incompleto":

- **GitHub:** en *Settings → Developer settings → Personal access tokens → Fine-grained tokens*, crea un token con acceso a *Public repositories (read-only)* y sin otros permisos.
- **NVD:** solicita una llave gratuita en [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key).

Kali usa `zsh` por defecto, así que guárdalas en `~/.zshrc`:

```bash
echo 'export GITHUB_TOKEN="pega_aqui_tu_token"' >> ~/.zshrc
echo 'export NVD_API_KEY="pega_aqui_tu_llave"' >> ~/.zshrc
source ~/.zshrc
```

Usa para esto un token **de solo lectura**, sin permisos de escritura: así, si se filtra, nadie puede
modificar tus repositorios. Estas llaves son secretos: no las pegues en reportes, capturas ni
repositorios.

### 9.2 Ver las vulnerabilidades ya publicadas del proyecto

Antes de escanear, revisa el historial de seguridad del proyecto. Te dice qué partes ya tuvieron
fallas y qué tipo de fallas suelen aparecer:

```bash
cd ~/hallazgo-trabajo
hallazgo conocidas https://github.com/glpi-project/glpi
```

✅ Deberías ver un resumen (cuántos avisos tienen commit de corrección y CWE, avisos por año y tipos
de falla más frecuentes) y la lista de los 25 avisos más recientes.

La primera vez descarga el historial de git del proyecto, sin el contenido de los archivos
(para GLPI son unos 50 MB), y lo guarda en `.hallazgo/cache/git/`. Ahí busca los commits cuyo mensaje
menciona cada GHSA o CVE: así encuentra correcciones que el aviso no enlaza.

Opciones útiles:

```bash
hallazgo conocidas https://github.com/glpi-project/glpi --desde 2024          # solo avisos recientes
hallazgo conocidas https://github.com/glpi-project/glpi --cwe 89              # solo inyección SQL
hallazgo conocidas https://github.com/glpi-project/glpi --archivos            # archivos que cambió cada corrección
hallazgo conocidas https://github.com/glpi-project/glpi --out glpi-cve.md     # lista completa en Markdown
```

Con `GITHUB_TOKEN` configurado (paso 9.1), además completa los avisos que vienen sin commit o sin CWE.

### 9.3 Buscar el canal de reporte

```bash
hallazgo contacto https://github.com/glpi-project/glpi
```

Si el proyecto tiene una página de política de seguridad propia, como Odoo, léela completa:
ahí dicen qué consideran dentro del alcance y dónde puedes hacer pruebas.

### 9.4 Escanear

`--keep` conserva el código para que puedas revisarlo en el triage y levantarlo en local:

```bash
hallazgo scan https://github.com/glpi-project/glpi --keep ~/hallazgo-lab/reales/glpi
```

Ahora el resultado viene en **dos cuadros**:

| Cuadro | Qué significa | Qué hacer |
| --- | --- | --- |
| **1 · Posiblemente ya conocidos** | El hallazgo coincide con un aviso publicado. Nivel **probable**: la corrección de ese aviso modificó el mismo archivo, o el aviso lo nombra, y además el tipo de falla (CWE) coincide. Nivel **posible**: coincide solo una de esas pistas | Abre el aviso y compara. Si ya está corregido, descártalo. Si la corrección quedó incompleta o hay una variante, **sí es un hallazgo nuevo** |
| **2 · Sin antecedentes conocidos** | No coincide con ningún aviso publicado | Son tus mejores candidatos. Revísalos primero en el triage |

Además pueden aparecer dos avisos:

- **Versión desactualizada:** analizaste un commit distinto al de la rama principal. Una falla en una versión antigua puede estar ya corregida: confirma que sigue en la versión más reciente antes de reportar.
- **Cruce incompleto:** alguna fuente no respondió (sin internet o límite de consultas). El cuadro 2 puede incluir fallas ya publicadas. Revisa el paso 9.1 y repite con `--refrescar`.

"Sin antecedentes" **no garantiza** que nadie lo haya reportado: puede existir un reporte privado
que el fabricante todavía no publica. Si te responden que ya lo tenían, es parte normal del proceso.

Los avisos se guardan en caché por 24 horas. Usa `--refrescar` para consultarlos de nuevo y
`--no-cruzar` para escanear sin consultar internet.

**Proyectos grandes, como Odoo:** clona el repositorio una vez y escanea un módulo a la vez. El cruce
funciona igual desde una subcarpeta, porque Hallazgo reconoce el repositorio y la ruta del módulo:

```bash
git clone --depth 1 --branch 20.0 https://github.com/odoo/odoo.git ~/hallazgo-lab/reales/odoo
hallazgo scan ~/hallazgo-lab/reales/odoo/addons/website_sale
```

### 9.5 Revisar, reproducir y reportar

1. Ejecuta `hallazgo triage`. Primero aparecen los candidatos **sin antecedentes**. Los que coinciden con un aviso aparecen al final, con el enlace al aviso para que los compares.
2. Lee el código alrededor de cada candidato: el triage humano es la parte más importante.
3. Reproduce la falla **solo en tu VM**, instalando el proyecto en local (paso 8). Nunca la pruebes contra una instalación de terceros.
4. Documenta y reporta siguiendo el paso 6.

**Consejo:** proyectos grandes como Moodle tardan más y usan más memoria. Si Semgrep se cae,
sube la RAM de la VM o agrega carpetas a `excluir` en `hallazgo.toml`. El análisis entre archivos es
lo que más tiempo toma (en GLPI, unos 4 minutos): para una primera pasada rápida usa
`--sin-entre-archivos` y luego repite el escaneo completo sobre los módulos que te interesen.

---

## 10. Actualizar o desinstalar

Para actualizar a la última versión publicada:

```bash
pipx upgrade hallazgo
```

Para actualizar también las apps de prueba y los scripts del laboratorio:

```bash
git -C ~/hallazgo-lab/hallazgo pull
```

Para desinstalar:

```bash
pipx uninstall hallazgo
```

Tus casos y escaneos no se borran al desinstalar: siguen en `~/hallazgo-trabajo/.hallazgo/`.

Si quieres modificar las reglas o contribuir al proyecto, instala desde el código siguiendo
[CONTRIBUTING.md](https://github.com/RodBarrera/hallazgo/blob/main/CONTRIBUTING.md).

---

## Solución de problemas

| Síntoma | Causa | Solución |
| --- | --- | --- |
| `error: externally-managed-environment` | Usaste `pip install` sobre el Python del sistema | Usa `pipx install hallazgo` |
| `hallazgo: command not found` | `~/.local/bin` no está en el `PATH` | Ejecuta `pipx ensurepath` y abre una terminal nueva |
| `pipx install` dice que Hallazgo necesita otra versión de Python | Tu sistema tiene un Python anterior a 3.11 | Actualiza el sistema (paso 1) o instala Python 3.11 o superior |
| `Error osv: ...` al escanear | Sin internet o DNS caído en la VM | Revisa que la red esté en NAT, o usa `--no-osv` |
| `git clone` falla con una URL | Sin red, o la URL está mal escrita | Prueba con `ping -c 1 github.com`; la URL debe ser la del repo, sin `/tree/...` |
| Semgrep se cierra o es muy lento | Falta memoria en repos grandes | Sube la RAM a 6–8 GB o excluye carpetas en `hallazgo.toml` |
| `bash: …/setup_lab.sh: Permission denied` | El script no tiene permiso de ejecución | Ejecútalo con `bash …/setup_lab.sh`, como en el paso 7 |
| `pipx install` falla al instalar Semgrep en un Mac con chip Apple (Kali ARM64) | Semgrep no tiene una versión compatible con esa combinación | Revisa el error. Si es de Semgrep, instálalo aparte con `pipx install semgrep` y repórtalo en un issue |
| Aparece **"Cruce incompleto"** | GitHub, NVD u OSV no respondieron, o llegaste al límite de consultas anónimas | Configura `GITHUB_TOKEN` y `NVD_API_KEY` (paso 9.1) y repite con `--refrescar` |
| `hallazgo conocidas` muestra 0 avisos | El proyecto no publica avisos, o no está en GitHub | Revisa también cve.org y la página de seguridad del proyecto: 0 no garantiza que no existan |
| `No existe el caso HLZ-...` | Estás en otra carpeta de trabajo | Ejecuta los comandos desde la carpeta donde hiciste `hallazgo init` |
| El triage dice que no hay candidatos | Ya se confirmaron o descartaron todos, o son de confianza baja | En la interfaz, pulsa `t` (confianza baja) o `r` (resueltos antes); los descartes quedan en `.hallazgo/descartados.txt` |
| El triage no sale con `q` | Hay un cuadro abierto (motivo o búsqueda) | Presiona `Esc` y luego `q`, o usa `Ctrl+Q` |
| El triage se ve con caracteres raros o sin colores | La terminal no soporta bien la interfaz | Usa otra terminal (QTerminal o la de VS Code) o `hallazgo triage --clasico` |

---

## Resumen de comandos

```bash
hallazgo init                                   # crear espacio de trabajo
hallazgo conocidas <URL> [--desde AÑO] [--cwe CWE-89] [--archivos] [--out avisos.md] [--todos]
hallazgo scan <carpeta|URL> [--ref TAG] [--keep DIR] [--sarif out.sarif] [--no-osv] [--no-cruzar] [--refrescar] [--sin-entre-archivos] [--sin-alcance] [--sin-validaciones]
hallazgo hallazgos [--validados]                # ver el último escaneo
hallazgo triage [--todos] [--clasico]           # confirmar o descartar candidatos
hallazgo cvss <ID>                              # severidad CVSS 4.0
hallazgo editar <ID> --impacto ... --reproduccion @pasos.md --afectadas ... --corregida ...
hallazgo report <ID> [--lang en] --out reporte.md
hallazgo cve <ID> --out cve.json
hallazgo status [<ID> --set <estado> --via ... --nota ... --cve ...]
hallazgo contacto <carpeta|URL>                 # canal de reporte del proyecto
```
