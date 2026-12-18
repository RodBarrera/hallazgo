# Laboratorio de Hallazgo en Kali Linux (VMware)

El objetivo del laboratorio es **medir** a Hallazgo antes de usarlo en proyectos reales:
cuántas fallas conocidas detecta (cobertura) y cuántos candidatos son ruido (falsos
positivos). Así cada mejora de reglas se puede comprobar con números.

## 1. Preparar la máquina virtual

| Ajuste | Recomendado | Motivo |
| --- | --- | --- |
| RAM | 4 GB o más | Semgrep usa bastante memoria en repos grandes como Juice Shop |
| CPU | 2 núcleos o más | Semgrep paraleliza por archivo |
| Disco | 40 GB | Los repos y sus dependencias ocupan varios GB |
| Red | NAT | Necesitas internet para clonar repos y consultar OSV.dev |
| Snapshot | Antes de empezar | Vuelves a un estado limpio si algo se rompe |

Actualiza Kali antes de instalar: `sudo apt update && sudo apt full-upgrade -y`.

## 2. Instalar Hallazgo y los objetivos

Copia la carpeta `hallazgo` a la VM (carpeta compartida de VMware, `scp` o un repo git) y ejecuta:

```bash
cd ~/Documents/hallazgo
bash lab/setup_lab.sh
```

El script instala Hallazgo con `pipx` y clona en `~/hallazgo-lab/objetivos`:

| Objetivo | Lenguaje | Qué aporta |
| --- | --- | --- |
| DVWA | PHP | Cada módulo tiene niveles low/medium/high/impossible: `impossible.php` es la versión segura y sirve para contar falsos positivos |
| PyGoat | Python (Django) | Fallas OWASP en una app Django real |
| NodeGoat | JavaScript (Express) | OWASP Top 10 en Node.js |
| Juice Shop | TypeScript | App grande y moderna: prueba de rendimiento y de ruido |
| fixtures-hallazgo | Python, PHP, JS | Fallas plantadas con su versión segura al lado |

## 3. Medir

```bash
cd ~/hallazgo-lab/trabajo
bash ~/Documents/hallazgo/lab/medir.sh
```

Luego revisa los candidatos de un objetivo con `hallazgo scan <carpeta>` y `hallazgo triage`,
y anota los resultados en `lab/metricas.md`:

- **Verdadero positivo**: la falla existe.
- **Falso positivo**: el código es seguro (por ejemplo, valida la entrada antes de usarla).
- **Falso negativo**: una falla conocida del objetivo que Hallazgo no reportó.

Precisión = VP / (VP + FP). Cobertura = VP / (VP + FN).

## 4. Línea base medida (prototipo 0.1.0, sin OSV)

| Objetivo | Candidatos | Confianza alta | Observaciones |
| --- | --- | --- | --- |
| fixtures-hallazgo | 22 | 10 | Las 20 fallas plantadas y los 2 secretos detectados; ningún caso marcado SEGURO aparece |
| DVWA | 22 | 10 | 2 falsos positivos en `exec/source/impossible.php`, que valida con `is_numeric` |
| Juice Shop | 24 | 2 | Detecta fallas conocidas: SQLi en login y búsqueda, `$where` de MongoDB, `eval`, clave privada embebida. Ruido: contraseñas de usuarios demo en `users.yml` (confianza baja) |
| NodeGoat | 4 | 3 | Los `eval` de contributions.js y la redirección abierta, todos reales |
| PyGoat | 29 | 3 | 20 de los 29 son `debug=True` de Flask, que ahora se marcan como informativos con confianza baja y el triage los oculta por defecto |

Escanear los cinco objetivos tarda unos 17 segundos.

Limitaciones observadas en DVWA, que son el primer trabajo de mejora:

1. **Validaciones por condición.** El análisis de flujo no entiende que `is_numeric($x)` dentro de un `if` hace seguro a `$x`.
2. **Flujo entre archivos.** En DVWA la entrada se lee en `source/low.php` y se imprime o incluye en `index.php`. Semgrep Community analiza un archivo a la vez, así que no detecta la mayoría de los XSS ni la inclusión de archivos. Es la limitación más importante para la fase 3 (alcanzabilidad).

## 5. Reproducir una falla en el laboratorio (opcional)

Para confirmar un candidato puedes levantar el objetivo **solo en tu VM** y probarlo ahí:

```bash
sudo apt install -y docker.io && sudo systemctl enable --now docker
sudo docker run --rm -d -p 127.0.0.1:8080:80 --name dvwa vulnerables/web-dvwa
# Abre http://127.0.0.1:8080 en Firefox dentro de Kali (admin / password)
sudo docker stop dvwa
```

Publica los puertos siempre en `127.0.0.1` para que las apps vulnerables no queden
expuestas a la red del host ni a tu red local.

## 6. Pasar a proyectos reales

Cuando la precisión en el laboratorio te parezca aceptable:

1. Elige un proyecto de la lista de 50 y revisa sus advisories previos para no duplicar.
2. Ejecuta `hallazgo contacto <URL>` para identificar el canal de reporte.
3. Ejecuta `hallazgo scan <URL> --keep ./proyecto` y luego `hallazgo triage`.
4. Reproduce cada candidato **en tu VM**, levantando el proyecto en local, nunca contra una instalación de terceros.
5. Documenta el caso (`cvss`, `editar`, `report`) y repórtalo de forma privada.
