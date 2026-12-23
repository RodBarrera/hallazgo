# Publicar Hallazgo en PyPI

Esta guía es para quienes mantienen el proyecto: explica cómo publicar una versión de Hallazgo en
[PyPI](https://pypi.org), para que cualquiera pueda instalarlo con `pipx install hallazgo`. Si publicas un
fork, usa tu usuario de GitHub en el paso 4 y un nombre de proyecto propio en `pyproject.toml`.

La publicación usa **Trusted Publishing**: PyPI confía en el workflow `publicar` de este repositorio y le
entrega una credencial temporal en cada ejecución. **No hay tokens de PyPI guardados en ningún lado**: ni
en GitHub, ni en tu Kali, ni en archivos. Además, cada paquete sale con una atestación (PEP 740) que
prueba que lo construyó este repositorio.

El flujo es:

```
git tag vX.Y.Z  →  tests (Python 3.11, 3.12, 3.13)  →  paquete  →  tu aprobación  →  PyPI  →  release de GitHub
```

---

## Primera vez (se hace una sola vez)

### 1. Confirmar que el nombre está libre

Abre <https://pypi.org/project/hallazgo/>. Si responde **404 Not Found**, el nombre está libre. Si la
página existe, alguien más ya lo usa: elige otro nombre y cámbialo en `name` de `pyproject.toml`.

> El paso 4 no reserva el nombre: queda reservado recién con la primera publicación. Si pasan días entre
> el paso 4 y el 7, vuelve a revisar.

### 2. Crear las cuentas

1. Crea una cuenta en <https://pypi.org/account/register/> y otra en
   <https://test.pypi.org/account/register/>. Son sitios distintos y la cuenta de uno no sirve en el otro.
2. En las dos, activa la **verificación en dos pasos** (*Account settings → Two factor authentication*),
   con una app autenticadora o una llave de seguridad. PyPI la exige para publicar.
3. Guarda los **códigos de recuperación** fuera de la VM (por ejemplo, en tu gestor de contraseñas).

### 3. Crear los entornos en GitHub

Los entornos permiten exigir tu aprobación antes de publicar, para que una etiqueta subida por error no
termine en PyPI.

1. En GitHub, abre el repositorio → **Settings → Environments → New environment**.
2. Nombre: `pypi` → **Configure environment**.
   - Marca **Required reviewers** y agrégate a ti mismo.
   - En **Deployment branches and tags**, elige *Selected branches and tags* → **Add deployment branch
     or tag rule** → tipo *Tag*, patrón `v*`.
   - **Save protection rules**.
3. Crea un segundo entorno llamado `testpypi`, sin reglas.

### 4. Registrar el publicador en PyPI y TestPyPI

En <https://pypi.org/manage/account/publishing/>, en **Add a new pending publisher → GitHub**:

| Campo | Valor |
| --- | --- |
| PyPI Project Name | `hallazgo` |
| Owner | `RodBarrera` |
| Repository name | `hallazgo` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

Haz lo mismo en <https://test.pypi.org/manage/account/publishing/>, con **Environment name** `testpypi`.

Si alguno de esos valores no coincide exactamente con el repositorio, la publicación falla con el error
`invalid-publisher`. Revisa mayúsculas y que el archivo se llame `publish.yml`.

### 5. Subir el workflow

El workflow está en `.github/workflows/publish.yml`. Súbelo con el resto de los cambios. Si subes código
con un token de GitHub, necesita el permiso `workflow` para modificar archivos de `.github/workflows/`:

```bash
cd hallazgo                      # la carpeta del repositorio
git add -A && git commit -m "Hallazgo v1.0: publicación en PyPI"
git push
```

**Todavía no subas la etiqueta.** Primero prueba en TestPyPI.

### 6. Probar en TestPyPI

1. En GitHub: **Actions → publicar → Run workflow** (rama `main`) → **Run workflow**.
2. Espera a que terminen `tests`, `paquete` y `testpypi` (unos 5 minutos).
3. Revisa la página: <https://test.pypi.org/project/hallazgo/>. Fíjate en que el README se vea bien.
4. Prueba la instalación. TestPyPI no tiene Semgrep ni las demás dependencias, así que se buscan
   en PyPI:

   ```bash
   pipx uninstall hallazgo
   pipx install hallazgo --index-url https://test.pypi.org/simple/ \
        --pip-args "--extra-index-url https://pypi.org/simple/"
   hallazgo version                  # Hallazgo X.Y.Z (beta)
   ```

5. Vuelve a tu instalación desde el código:

   ```bash
   pipx uninstall hallazgo
   cd hallazgo && pipx install .   # desde la carpeta del repositorio
   ```

> TestPyPI, igual que PyPI, no acepta subir dos veces el mismo número de versión. Si necesitas repetir la
> prueba con cambios, sube antes la versión en `src/hallazgo/__init__.py` (por ejemplo, a 1.0.1).

### 7. Publicar en PyPI

```bash
cd hallazgo                      # la carpeta del repositorio
git tag v1.0.0
git push origin v1.0.0
```

1. En **Actions → publicar** verás la ejecución de la etiqueta. Cuando lleguen `tests` y `paquete` en
   verde, el trabajo `pypi` queda en **Waiting**.
2. Abre la ejecución → **Review deployments** → marca `pypi` → **Approve and deploy**.
3. Al terminar, el workflow crea la release `v1.0.0` en GitHub, con el wheel, el código fuente y las notas
   del CHANGELOG.

Verifica:

- <https://pypi.org/project/hallazgo/> muestra la versión 1.0.0 y el README.
- En tu equipo:

  ```bash
  pipx uninstall hallazgo
  pipx install hallazgo
  hallazgo version
  ```

---

## Versiones siguientes

1. Cambia la versión en `src/hallazgo/__init__.py`. Es el único lugar: `pyproject.toml` la lee de ahí.
2. Agrega la sección en `CHANGELOG.md` con el formato `## X.Y.Z — AAAA-MM-DD`. El workflow la usa como
   notas de la release.
3. Commit, etiqueta y push:

   ```bash
   git add -A && git commit -m "Hallazgo vX.Y"
   git tag vX.Y.Z && git push && git push origin vX.Y.Z
   ```

4. Aprueba el despliegue en Actions.

Si la etiqueta no coincide con la versión del código, el trabajo `paquete` se detiene con un error, antes
de publicar nada.

## Si algo sale mal

| Problema | Causa | Solución |
| --- | --- | --- |
| `invalid-publisher` en el trabajo `pypi` | El publicador de PyPI no coincide con el repositorio, el workflow o el entorno | Revisa el paso 4: `RodBarrera`, `hallazgo`, `publish.yml`, `pypi` |
| `File already exists` | Esa versión ya se publicó | Sube la versión: PyPI nunca permite reutilizar un número, ni después de borrar el archivo |
| La etiqueta no coincide con la versión | `vX.Y.Z` distinto de `__version__` | Borra la etiqueta (`git tag -d vX.Y.Z && git push origin :vX.Y.Z`), corrige y vuelve a etiquetar |
| El trabajo `pypi` no aparece | La etiqueta no tiene la forma `vX.Y.Z` | Usa tres números: `v1.0.0`, no `v1.0` |
| Publicaste una versión con un error grave | — | En PyPI, *Manage → Releases → Options → Yank*: deja de instalarse por defecto, pero no se borra. Publica una versión corregida |

---

**Autor:** Jorge Barrera Espinoza — Ingeniero en Ciberseguridad
