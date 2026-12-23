# Contribuir a Hallazgo

¡Gracias por tu interés! La contribución más valiosa ahora son **reglas nuevas que no generen ruido**.

## Preparar el entorno

```bash
git clone https://github.com/RodBarrera/hallazgo.git
cd hallazgo
python3 -m venv .venv && source .venv/bin/activate
pip install -e . pytest
pytest -q
```

## Agregar o mejorar una regla

1. Edita el archivo del lenguaje en `src/hallazgo/rules/` (`python.yml`, `php.yml`, `javascript.yml`, `go.yml`, `java.yml`, `docker.yml` o `kubernetes.yml`).
2. Cada regla necesita estos campos en `metadata`:
   - `title`: título corto en español.
   - `cwe`: lista con el formato `"CWE-89: Nombre"`.
   - `confidence`: `LOW`, `MEDIUM` o `HIGH`.
   - `remediation`: cómo corregir la falla.
3. Agrega a `tests/fixtures/` **un caso vulnerable**, marcado con el comentario `# VULN: CWE-XX` (o `// VULN:`), y **un caso seguro**, marcado con `# SEGURO`.
4. Ejecuta `pytest -q`. El test exige que se detecten todas las líneas `VULN` y ninguna línea `SEGURO`.
5. Si puedes, mide también en el laboratorio (`lab/medir.sh`) y anota el resultado en `lab/metricas.md`.

## Pull requests

- Un cambio por PR, con una descripción de qué mejora y cómo lo mediste.
- No incluyas detalles de vulnerabilidades **no divulgadas** de proyectos reales: ni en issues, ni en PRs, ni en los fixtures. Los fixtures deben ser código sintético.
- Mantén los mensajes de la CLI en español.

## Publicar una versión (mantenedores)

Las versiones se publican en PyPI desde GitHub Actions, sin tokens, al subir una etiqueta `vX.Y.Z`. El paso
a paso está en [docs/PUBLICAR.md](https://github.com/RodBarrera/hallazgo/blob/main/docs/PUBLICAR.md).

## Reportar una vulnerabilidad en Hallazgo

No abras un issue público. Sigue [SECURITY.md](https://github.com/RodBarrera/hallazgo/blob/main/SECURITY.md).
