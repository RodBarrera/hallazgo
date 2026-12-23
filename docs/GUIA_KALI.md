# Guía paso a paso: Hallazgo en Kali Linux (VMware)

Esta guía lleva desde una máquina virtual nueva hasta un caso de divulgación documentado,
pasando por el laboratorio y la publicación del proyecto en GitHub.
Cada paso indica qué deberías ver si todo salió bien.

**Tiempo estimado:** 45 a 60 minutos la primera vez.

### Mapa de carpetas

Toda la guía usa estas tres carpetas. Mantenerlas separadas evita confusiones y evita
subir por error a GitHub detalles de fallas que aún no divulgas.

| Carpeta | Qué contiene | Se crea en |
| --- | --- | --- |
| `~/Documents/hallazgo` | El código de la herramienta (el zip descomprimido) | Paso 2 |
| `~/hallazgo-trabajo` | Tus escaneos y casos reales (`.hallazgo/`, `hallazgo.toml`) | Paso 5 |
| `~/hallazgo-lab` | Los proyectos vulnerables del laboratorio y los resultados de las mediciones | Paso 8 |

`~` es tu carpeta personal (`/home/kali`). Por ejemplo, `~/Documents/hallazgo` es `/home/kali/Documents/hallazgo`.

| Paso | Qué haces |
| --- | --- |
| 1 | Preparar la máquina virtual |
| 2 | Copiar Hallazgo a Kali |
| 3 | Instalar dependencias del sistema |
| 4 | Instalar Hallazgo |
| 5 | Crear tu espacio de trabajo |
| 6 | Primer escaneo |
| 7 | Ciclo completo de un caso |
| 8 | Montar y medir el laboratorio |
| 9 | Reproducir una falla en Docker (opcional) |
| 10 | Analizar un proyecto real y cruzarlo con sus CVE publicados |
| 11 | Publicar el proyecto en GitHub |
| 12 | Actualizar o desinstalar |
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
   | Network Adapter | NAT | Necesitas internet para clonar repos y consultar OSV.dev |

3. Enciende la VM e inicia sesión. Las imágenes oficiales usan el usuario `kali` y la contraseña `kali`. Cámbiala con `passwd`.
4. Actualiza el sistema y reinicia:

   ```bash
   sudo apt update && sudo apt full-upgrade -y
   sudo reboot
   ```

5. Toma un snapshot llamado **"Kali limpio"** (*VM → Snapshot → Take Snapshot*). Si algo se rompe, vuelves a este punto.

---

## 2. Copiar Hallazgo a Kali

Elige una de estas opciones.

**Opción A: arrastrar el archivo.** Las imágenes de Kali para VMware traen `open-vm-tools`, así que puedes arrastrar el zip del proyecto (`hallazgo-<versión>.zip`) desde tu equipo al escritorio de Kali.

**Opción B: carpeta compartida.** En *VM → Settings → Options → Shared Folders*, elige *Always enabled* y agrega la carpeta donde está el zip. Luego, en Kali:

```bash
sudo mkdir -p /mnt/hgfs
sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other
ls /mnt/hgfs
```

**Opción C: desde GitHub.** Si ya publicaste el proyecto (paso 11):

```bash
git clone https://github.com/TU_USUARIO/hallazgo.git ~/Documents/hallazgo
```

Con las opciones A o B, descomprime el zip **en la carpeta Documents**. No instales ni trabajes directamente desde `/mnt/hgfs`, porque los permisos de esa carpeta dan problemas.

```bash
cd ~/Documents
unzip ~/Desktop/hallazgo-*.zip         # cambia la ruta si el zip quedó en otra carpeta
ls ~/Documents/hallazgo
```

También puedes hacerlo con el explorador de archivos: mueve el zip a `Documents`, haz clic
derecho sobre él y elige *Extract Here*.

✅ Deberías ver: `LICENSE  README.md  SECURITY.md  docs  lab  pyproject.toml  src  tests`

⚠️ Si en cambio ves **otra carpeta llamada `hallazgo`** adentro, el zip quedó anidado
(`~/Documents/hallazgo/hallazgo`). Corrígelo así:

```bash
cd ~/Documents
mv hallazgo hallazgo-tmp && mv hallazgo-tmp/hallazgo hallazgo && rmdir hallazgo-tmp
ls ~/Documents/hallazgo
```

---

## 3. Instalar dependencias del sistema

Kali protege el Python del sistema, y `pip install` directo falla con el error
`externally-managed-environment`. Por eso se usa `pipx`, que instala cada herramienta en su propio entorno.

```bash
sudo apt install -y pipx git jq unzip
pipx ensurepath
```

**Cierra la terminal y abre una nueva** para que se cargue el nuevo `PATH`.

---

## 4. Instalar Hallazgo

```bash
cd ~/Documents/hallazgo
pipx install .
```

> Si solo quieres usar Hallazgo, sin el código fuente, basta con `pipx install hallazgo` (desde PyPI) y
> puedes saltarte el paso 2. Esta guía instala desde el código porque así puedes correr los tests y
> modificar las reglas.

La primera vez tarda uno o dos minutos, porque también descarga Semgrep.

```bash
hallazgo version
hallazgo --help
```

✅ Deberías ver `Hallazgo 1.0.0` y la lista de comandos: `init`, `scan`, `hallazgos`, `triage`, `cvss`, `editar`, `report`, `cve`, `status`, `conocidas` y `contacto`.

### (Opcional) Ejecutar los tests

Esto confirma que las reglas detectan todas las fallas plantadas y ningún caso seguro:

```bash
python3 -m venv ~/.venvs/hallazgo-dev
source ~/.venvs/hallazgo-dev/bin/activate
pip install -e ~/Documents/hallazgo pytest
cd ~/Documents/hallazgo && python -m pytest -q
deactivate
```

✅ Deberías ver: `7 passed`

---

## 5. Crear tu espacio de trabajo

Hallazgo guarda escaneos y casos en la carpeta donde lo ejecutas, dentro de `.hallazgo/`.
Usa una carpeta **separada** del código de la herramienta. Así nunca subirás por error
detalles de fallas aún no divulgadas al publicar el repo.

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
credito = "Tu Nombre (Universidad Mayor)"
```

Guarda con `Ctrl+O` y `Enter`, y sal con `Ctrl+X`.

---

## 6. Primer escaneo

Escanea las apps de prueba que vienen con el proyecto. Tienen fallas plantadas a propósito.

```bash
cd ~/hallazgo-trabajo
hallazgo scan ~/Documents/hallazgo/tests/fixtures
```

✅ Deberías ver un resumen con **59 candidatos** en Python, PHP, JavaScript, Go y Java (10 de ellos entre archivos), **28 de configuración (IaC)** y una tabla como esta:

```
┏━━━┳━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┓
┃ # ┃ Severidad ┃ Confianza ┃ CWE     ┃ Regla                ┃ Ubicación    ┃
┡━━━╇━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━┩
│ 1 │ high      │ alta      │ CWE-78  │ js-command-injection │ server.js:12 │
│ 2 │ high      │ alta      │ CWE-95  │ js-code-injection    │ server.js:20 │
│ 3 │ high      │ media     │ CWE-89  │ js-sqli-string-query │ server.js:24 │
...
```

Como las apps de prueba no son un repositorio git, verás una nota que dice que no se consultaron
GitHub ni NVD, y todos los candidatos aparecerán en el cuadro **"Sin antecedentes conocidos"**.
Es lo esperado: el cruce con vulnerabilidades publicadas se explica en el paso 10.

Sin internet, agrega `--no-osv --no-cruzar` para no hacer consultas en línea.

Los candidatos marcados como *"Detectado por el análisis entre archivos"* son flujos en los que la
entrada se lee en un archivo y llega a una operación peligrosa en otro, ya sea por un `include` de PHP
o a través de una función definida en otro archivo. En el triage verás dónde se lee la entrada y por
qué función pasa. Este análisis hace el escaneo más lento; si necesitas un resultado rápido, agrega
`--sin-entre-archivos`.

La columna **Alcance** indica cómo se llega a cada candidato: `pública` (desde una ruta o página que no
pide iniciar sesión), `con login` (la entrada exige sesión) o `sin entrada` (no se encontró ninguna
entrada que llegue a ese código). Dentro de cada severidad, lo público aparece primero, porque es lo
más grave. En el triage verás la entrada exacta, el camino de funciones y la verificación de sesión
encontrada. Es una pista: confírmala en tu despliegue local antes de reportar. Para omitirla, agrega
`--sin-alcance`.

Si el panel muestra **"Validados en el código"**, Hallazgo descartó flujos en los que el código valida
la entrada antes de usarla (por ejemplo, `if (!is_numeric($id)) exit;`). Para verlos, con la
validación encontrada y su línea: `hallazgo hallazgos --validados`. Si alguna no te convence, repite
el escaneo con `--sin-validaciones` y revísala en el triage.

Los hallazgos de **configuración de despliegue (IaC)** (Dockerfile, docker-compose, Kubernetes) salen en un
cuadro aparte. Casi nunca son material para un CVE: lo son solo si es la configuración oficial que el
proyecto publica (su imagen en Docker Hub, su chart de Helm, el manifiesto de instalación de la
documentación) y deja expuesto a quien la usa tal cual. Si es un ejemplo o un entorno de desarrollo,
repórtalo al proyecto como una mejora, no como una vulnerabilidad.

Para ver de nuevo el último resultado: `hallazgo hallazgos`

---

## 7. Ciclo completo de un caso

Este paso recorre todo el proceso con una de las fallas plantadas. Es lo mismo que harás con un hallazgo real.

### 7.1 Revisar candidatos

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
| `q` | Salir (lo decidido ya quedó guardado) |

Confirma uno con `c`. ✅ Deberías ver el aviso `Caso HLZ-2026-0001 creado` y una ✔ verde en la fila. El
número cambia según el año y la cantidad de casos que tengas.

El código con contexto y la tecla `e` necesitan el proyecto en el disco: si escaneaste una URL, repite con
`hallazgo scan URL --keep ~/hallazgo-lab/proyecto`. Si prefieres el modo anterior, con una pregunta por
candidato, usa `hallazgo triage --clasico`.

### 7.2 Calcular la severidad (CVSS 4.0)

```bash
hallazgo cvss HLZ-2026-0001
```

El asistente pregunta cada métrica base. Por ejemplo, para una inyección de comandos en una
ruta web sin autenticación: `AV=N, AC=L, AT=N, PR=N, UI=N, VC=H, VI=H, VA=H, SC=N, SI=N, SA=N`.

✅ Deberías ver el vector y el puntaje, por ejemplo `9.3 (Critical)`.

### 7.3 Completar el reporte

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

### 7.4 Generar el reporte y el borrador de CVE

```bash
hallazgo report HLZ-2026-0001 --out reporte.md             # en español
hallazgo report HLZ-2026-0001 --lang en --out report.md    # en inglés
hallazgo cve HLZ-2026-0001 --out cve-borrador.json
```

Para leer el reporte en la terminal: `less reporte.md`, o ábrelo con Mousepad.

### 7.5 Registrar el envío y hacer seguimiento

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

---

## 8. Montar y medir el laboratorio

El laboratorio descarga el código de aplicaciones vulnerables a propósito. Sirve para medir
cuántas fallas detecta Hallazgo y cuánto ruido genera, antes de usarlo en proyectos reales.

```bash
cd ~/Documents/hallazgo
bash lab/setup_lab.sh
```

El script pide tu contraseña de `sudo`, reinstala Hallazgo y clona en `~/hallazgo-lab/objetivos`:
DVWA (PHP), PyGoat (Python), NodeGoat (Node.js), Juice Shop (TypeScript) y las apps de prueba
del proyecto. Al final ejecuta `hallazgo init` en `~/hallazgo-lab/trabajo`: responde `s`.

Ahora mide:

```bash
cd ~/hallazgo-lab/trabajo
bash ~/Documents/hallazgo/lab/medir.sh
```

✅ Deberías ver una tabla parecida a esta:

```
Objetivo             Candidatos  Conf.alta   Deps c/CVE     Seg.
dvwa                         34         11            0       30
fixtures-hallazgo            28         13          ...       12
juice-shop                   24          2          ...        6
nodegoat                      4          3          ...        2
pygoat                       29          3          ...        2
```

La columna *Deps c/CVE* depende de lo que responda OSV.dev ese día. Los resultados JSON y SARIF
quedan en `~/hallazgo-lab/resultados/<fecha>/`.

Para revisar un objetivo en detalle:

```bash
hallazgo scan ~/hallazgo-lab/objetivos/dvwa
hallazgo triage
```

**Qué observar en DVWA:** cada módulo tiene los niveles `low`, `medium`, `high` e `impossible`.
`impossible.php` es la versión segura, así que todo lo que Hallazgo marque ahí es un falso
positivo. Anota tus resultados en `~/Documents/hallazgo/lab/metricas.md`.

Estos proyectos son vulnerables a propósito y sus fallas ya son conocidas: **no se reportan como CVE**.

Toma un snapshot llamado **"Laboratorio listo"**.

---

## 9. Reproducir una falla en Docker (opcional)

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

## 10. Analizar un proyecto real

Hallazgo analiza cualquier código que tengas en una carpeta, no solo proyectos de GitHub. Una URL de
git (GitHub, GitLab, Codeberg u otro servidor) es un atajo para que lo descargue por ti. Si el
código viene en un zip o un `.tar.gz`, descomprímelo en `~/hallazgo-lab/reales` y escanea esa carpeta.

### 10.1 (Recomendado) Llaves para consultar vulnerabilidades publicadas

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

Estas llaves son secretos: no las pegues en reportes, capturas ni repositorios.

### 10.2 Ver las vulnerabilidades ya publicadas del proyecto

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

Con `GITHUB_TOKEN` configurado (paso 10.1), además completa los avisos que vienen sin commit o sin CWE.

### 10.3 Buscar el canal de reporte

```bash
hallazgo contacto https://github.com/glpi-project/glpi
```

Si el proyecto tiene una página de política de seguridad propia, como Odoo, léela completa:
ahí dicen qué consideran dentro del alcance y dónde puedes hacer pruebas.

### 10.4 Escanear

`--keep` conserva el código para que puedas revisarlo y levantarlo en local:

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
- **Cruce incompleto:** alguna fuente no respondió (sin internet o límite de consultas). El cuadro 2 puede incluir fallas ya publicadas. Revisa el paso 10.1 y repite con `--refrescar`.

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

### 10.5 Revisar, reproducir y reportar

1. Ejecuta `hallazgo triage`. Primero aparecen los candidatos **sin antecedentes**. Los que coinciden con un aviso aparecen al final, con el enlace al aviso para que los compares.
2. Lee el código alrededor de cada candidato: el triage humano es la parte más importante.
3. Reproduce la falla **solo en tu VM**, instalando el proyecto en local (paso 9). Nunca la pruebes contra una instalación de terceros.
4. Documenta y reporta siguiendo el paso 7.

**Consejo:** proyectos grandes como Moodle tardan más y usan más memoria. Si Semgrep se cae,
sube la RAM de la VM o agrega carpetas a `excluir` en `hallazgo.toml`. El análisis entre archivos es
lo que más tiempo toma (en GLPI, unos 4 minutos): para una primera pasada rápida usa
`--sin-entre-archivos` y luego repite el escaneo completo sobre los módulos que te interesen.

---

## 11. Publicar el proyecto en GitHub

### 11.1 Antes de publicar

- Verifica que la carpeta `~/Documents/hallazgo` **no contenga** una carpeta `.hallazgo/` ni un `hallazgo.toml`. Tus casos deben vivir en `~/hallazgo-trabajo`. El `.gitignore` los excluye igual, como protección extra.
- En `README.md`, reemplaza `TU_USUARIO` por tu usuario de GitHub.

### 11.2 Crear el repositorio vacío en github.com

1. Entra a [github.com/new](https://github.com/new).
2. *Repository name:* `hallazgo`. *Description:* "Detecta vulnerabilidades en código open source y documenta cada hallazgo para divulgación coordinada".
3. Elige **Public**.
4. **No marques** *Add a README file*, *.gitignore* ni *license*: el proyecto ya los trae, y si GitHub los crea el primer push falla.
5. Haz clic en **Create repository**.

### 11.3 Crear un token para subir código (uno para todos tus repositorios)

Al hacer `git push`, GitHub no acepta la contraseña de tu cuenta: pide un *token*. Crea uno solo,
válido para todos tus repositorios, y renuévalo cada 90 días.

1. En GitHub, ve a *Settings → Developer settings → Personal access tokens → Tokens (classic) → Generate new token (classic)*.
2. *Note:* `kali-git`. *Expiration:* **90 days**.
3. Marca solo **repo** y **workflow**. *workflow* es necesario para subir el archivo de tests de GitHub Actions.
4. Haz clic en **Generate token** y cópialo. Empieza con `ghp_` y GitHub lo muestra una sola vez.

Al renovarlo, borra el token anterior en la misma página. GitHub te avisa por correo antes de que caduque.

No guardes este token en `~/.zshrc` ni en ningún archivo: puede modificar todos tus repositorios.
Para que Hallazgo consulte CVE, usa el token de solo lectura del paso 10.1.

*Alternativa sin vencimiento:* una llave SSH (`ssh-keygen -t ed25519`) agregada en
*Settings → SSH and GPG keys*, con el remoto `git@github.com:TU_USUARIO/hallazgo.git`.

### 11.4 Subir el código desde Kali

Reemplaza `TU_USUARIO` por tu usuario de GitHub en los comandos:

```bash
cd ~/Documents/hallazgo
sed -i 's/TU_USUARIO/tu-usuario-real/g' README.md CONTRIBUTING.md

git config --global user.name "Tu Nombre"
git config --global user.email "tu-correo@ejemplo.com"
git config --global credential.helper 'cache --timeout=28800'

git init -b main
git add .
git status
```

✅ En la lista de `git status` **no** deben aparecer `.hallazgo/` ni `hallazgo.toml`.

Carga el token en la memoria de git. Así evitas errores al pegarlo, y nunca se escribe en un archivo:

```bash
read -rs "GH_TOKEN?Pega el token y presiona Enter: "; echo
GH_TOKEN=$(printf %s "$GH_TOKEN" | tr -d '\r\n ')
echo "${GH_TOKEN:0:4}"
```

Debe mostrar `ghp_`. Entonces:

```bash
printf 'protocol=https\nhost=github.com\nusername=TU_USUARIO\npassword=%s\n\n' "$GH_TOKEN" | git credential approve
unset GH_TOKEN

git commit -m "Hallazgo v0.2"
git remote add origin https://github.com/TU_USUARIO/hallazgo.git
git push -u origin main
```

El token queda en memoria durante 8 horas. Después de ese tiempo, o si reinicias la VM, repite los
comandos `read` … `unset` antes del siguiente push.

✅ Recarga la página del repositorio en GitHub: deberías ver el README con el diagrama.

Si no quieres que tu correo personal quede en el historial público, en GitHub ve a
*Settings → Emails*, activa **Keep my email addresses private** y usa en `user.email` la dirección
`…@users.noreply.github.com` que aparece ahí.

| Error al subir | Solución |
| --- | --- |
| `Unable to locate package gh` | No necesitas `gh`: esta guía usa solo `git` |
| `credential value for password contains carriage return` | El token se pegó con un salto de línea: cárgalo con los comandos `read` de arriba |
| `Permission to … denied` (403) | El token no tiene permiso de escritura. Usa un token clásico con **repo** y **workflow** |
| `refusing to allow a Personal Access Token to create or update workflow` | Al token le falta el permiso **workflow** |
| `remote origin already exists` | Ejecuta `git remote set-url origin https://github.com/TU_USUARIO/hallazgo.git` |
| `src refspec main does not match any` | El commit no se creó. Revisa `user.name` y `user.email` y repite `git commit` |
| `rejected ... fetch first` | El repo no estaba vacío (se creó con README o licencia). Bórralo y créalo de nuevo sin marcar nada |
| `error: 503` | Falla temporal de GitHub: espera unos minutos y repite |

### 11.5 Configurar el repositorio en GitHub

1. **Settings → Security → Private vulnerability reporting → Enable.** Así funciona el `SECURITY.md` del proyecto: el proyecto debe practicar lo que promueve.
2. **Actions:** revisa que el workflow `tests` termine en verde después del primer push.
3. **About (engranaje en la página principal):** agrega temas como `security`, `sast`, `vulnerability-disclosure`, `cve`, `semgrep`, `python` y `chile`.
4. **Releases y PyPI:** desde la v1.0, al subir una etiqueta `vX.Y.Z` el workflow `publicar` publica en PyPI y crea la release de GitHub. La primera vez hay que configurar PyPI: sigue [PUBLICAR.md](PUBLICAR.md).

---

## 12. Actualizar o desinstalar

Después de modificar el código, o de hacer `git pull`:

```bash
cd ~/Documents/hallazgo
pipx install --force .
```

Para trabajar en el código sin reinstalar cada vez, usa el entorno de desarrollo del paso 4
(`source ~/.venvs/hallazgo-dev/bin/activate`): con `pip install -e`, los cambios se aplican al instante.

Para desinstalar:

```bash
pipx uninstall hallazgo
```

---

## Solución de problemas

| Síntoma | Causa | Solución |
| --- | --- | --- |
| `error: externally-managed-environment` | Usaste `pip install` sobre el Python del sistema | Usa `pipx install .`, o un venv para desarrollo |
| `hallazgo: command not found` | `~/.local/bin` no está en el `PATH` | Ejecuta `pipx ensurepath` y abre una terminal nueva |
| `Error osv: ...` al escanear | Sin internet o DNS caído en la VM | Revisa que la red esté en NAT, o usa `--no-osv` |
| `git clone` falla con una URL | Sin red, o la URL está mal escrita | Prueba con `ping -c 1 github.com`; la URL debe ser la del repo, sin `/tree/...` |
| Semgrep se cierra o es muy lento | Falta memoria en repos grandes | Sube la RAM a 6–8 GB o excluye carpetas en `hallazgo.toml` |
| `Permission denied` con `/mnt/hgfs` | Permisos de la carpeta compartida | Copia el proyecto a `~/Documents` antes de instalar (paso 2) |
| `bash: lab/setup_lab.sh: Permission denied` | El script no tiene permiso de ejecución | Ejecútalo con `bash lab/setup_lab.sh` |
| `pipx install` falla al instalar Semgrep en un Mac con chip Apple (Kali ARM64) | Semgrep no tiene una versión compatible con esa combinación | Revisa el error. Si es de Semgrep, instálalo aparte con `pipx install semgrep` y repórtalo en un issue |
| `ModuleNotFoundError: No module named 'hallazgo'` al correr los tests | Moviste la carpeta después de `pip install -e`, o se ejecutó otro `pytest` | Con el entorno activo: `pip install -e ~/Documents/hallazgo pytest` y luego `python -m pytest -q` |
| Aparece **"Cruce incompleto"** | GitHub, NVD u OSV no respondieron, o llegaste al límite de consultas anónimas | Configura `GITHUB_TOKEN` y `NVD_API_KEY` (paso 10.1) y repite con `--refrescar` |
| `hallazgo conocidas` muestra 0 avisos | El proyecto no publica avisos, o no está en GitHub | Revisa también cve.org y la página de seguridad del proyecto: 0 no garantiza que no existan |
| `No existe el caso HLZ-...` | Estás en otra carpeta de trabajo | Ejecuta los comandos desde la carpeta donde hiciste `hallazgo init` |
| El triage dice que no hay candidatos | Ya se confirmaron o descartaron todos, o son de confianza baja | En la interfaz, pulsa `t` (confianza baja) o `r` (resueltos antes); los descartes quedan en `.hallazgo/descartados.txt` |
| El triage se ve con caracteres raros o sin colores | La terminal no soporta bien la interfaz | Usa otra terminal (QTerminal o la de VS Code) o `hallazgo triage --clasico` |

---

## Resumen de comandos

```bash
hallazgo init                                   # crear espacio de trabajo
hallazgo conocidas <URL> [--desde AÑO] [--cwe CWE-89] [--archivos] [--out avisos.md] [--todos]
hallazgo scan <carpeta|URL> [--ref TAG] [--keep DIR] [--sarif out.sarif] [--no-osv] [--no-cruzar] [--refrescar] [--sin-entre-archivos] [--sin-alcance] [--sin-validaciones]
hallazgo hallazgos                              # ver el último escaneo
hallazgo triage [--todos] [--clasico]           # confirmar o descartar candidatos
hallazgo cvss <ID>                              # severidad CVSS 4.0
hallazgo editar <ID> --impacto ... --reproduccion @pasos.md --afectadas ... --corregida ...
hallazgo report <ID> [--lang en] --out reporte.md
hallazgo cve <ID> --out cve.json
hallazgo status [<ID> --set <estado> --via ... --nota ... --cve ...]
hallazgo contacto <carpeta|URL>                 # canal de reporte del proyecto
```
