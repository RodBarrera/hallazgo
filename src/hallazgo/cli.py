"""Interfaz de línea de comandos de Hallazgo."""

from __future__ import annotations

import json
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax
from rich.table import Table

from . import __estado__, __version__, contact, cvss_wizard, triage
from . import known as known_mod
from . import reach as reach_mod
from . import validation as validation_mod
from . import triage_ops
from .config import ACCEPTANCE_TEXT, DEFAULT_CONFIG, load_config
from .detectors.osv_detector import OSVDetector
from .detectors.secrets_detector import SecretsDetector
from .detectors.interfile import InterfileDetector
from .detectors.semgrep_detector import SemgrepDetector
from .exporters import cve_json, cvd_report, sarif
from .models import CaseStatus, Finding, ScanResult
from .source import checkout
from .store import Store

app = typer.Typer(help="Hallazgo: detecta vulnerabilidades y documenta cada hallazgo para divulgación coordinada.",
                  no_args_is_help=True, add_completion=False)
console = Console()

class Confirma(Confirm):
    """Confirmación en español: acepta s/sí/y y n/no."""
    choices = ["s", "n"]
    validate_error_message = "[prompt.invalid]Responde s o n"

    def process_response(self, value: str) -> bool:
        v = value.strip().lower()
        if v in ("s", "si", "sí", "y", "yes"):
            return True
        if v in ("n", "no"):
            return False
        from rich.prompt import InvalidResponse
        raise InvalidResponse(self.validate_error_message)


CWE_NAMES = {
    "CWE-79": "XSS", "CWE-89": "Inyección SQL", "CWE-78": "Inyección de comandos", "CWE-77": "Inyección de comandos",
    "CWE-94": "Inyección de código", "CWE-95": "eval", "CWE-22": "Recorrido de rutas", "CWE-98": "Inclusión de archivos",
    "CWE-502": "Deserialización", "CWE-918": "SSRF", "CWE-601": "Redirección abierta", "CWE-352": "CSRF",
    "CWE-284": "Control de acceso", "CWE-285": "Autorización", "CWE-862": "Falta de autorización",
    "CWE-863": "Autorización incorrecta", "CWE-639": "IDOR", "CWE-287": "Autenticación", "CWE-200": "Exposición de información",
    "CWE-434": "Subida de archivos", "CWE-1336": "Inyección de plantillas", "CWE-611": "XXE", "CWE-798": "Credenciales embebidas",
    "CWE-269": "Privilegios", "CWE-640": "Recuperación de contraseña", "CWE-613": "Sesión", "CWE-20": "Validación de entrada",
}

REACH_ORDER = {"publica": 0, "autenticada": 1, "desconocido": 2, "sin_entrada": 3}
REACH_LABEL = {"publica": "[bold red]pública[/]", "autenticada": "[yellow]con login[/]",
               "sin_entrada": "[dim]sin entrada[/]", "desconocido": "[dim]?[/]"}

SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
FOLLOW_UPS = (7, 14, 30)


def _require_acceptance(cfg) -> None:
    if cfg.accepted_flag.exists():
        return
    console.print(Panel(ACCEPTANCE_TEXT, title="Uso responsable", border_style="yellow"))
    if not Confirma.ask("¿Aceptas estas condiciones?", default=False):
        raise typer.Exit(1)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.accepted_flag.write_text(datetime.now().isoformat())


def _store():
    cfg = load_config()
    _require_acceptance(cfg)
    return cfg, Store(cfg)


@app.command()
def version():
    """Muestra la versión."""
    console.print(f"Hallazgo {__version__} ({__estado__})")


@app.command()
def init():
    """Crea hallazgo.toml en la carpeta actual (tu espacio de trabajo)."""
    path = Path.cwd() / "hallazgo.toml"
    if path.exists():
        console.print("[yellow]Ya existe hallazgo.toml[/yellow]")
    else:
        path.write_text(DEFAULT_CONFIG)
        console.print(f"[green]Creado[/green] {path}")
    cfg = load_config(Path.cwd())
    _require_acceptance(cfg)
    Store(cfg)
    console.print("Espacio de trabajo listo. Siguiente paso: [bold]hallazgo scan <carpeta o URL>[/bold]")


@app.command()
def scan(
    target: str = typer.Argument(..., help="Carpeta local o URL de git (https://github.com/org/repo)"),
    ref: Optional[str] = typer.Option(None, "--ref", help="Tag, rama o commit a analizar (solo URL)"),
    keep: Optional[Path] = typer.Option(None, "--keep", help="Conservar el clon en esta carpeta"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif", help="Escribir resultados SARIF 2.1.0"),
    no_osv: bool = typer.Option(False, "--no-osv", help="No consultar OSV.dev para dependencias (modo sin red)"),
    no_cruzar: bool = typer.Option(False, "--no-cruzar", help="No cruzar con vulnerabilidades ya publicadas del proyecto"),
    refrescar: bool = typer.Option(False, "--refrescar", help="Ignorar la caché de vulnerabilidades conocidas"),
    sin_historial: bool = typer.Option(False, "--sin-historial", help="No descargar el historial de git para el cruce"),
    sin_entre_archivos: bool = typer.Option(False, "--sin-entre-archivos",
                                            help="Omitir el análisis entre archivos (más rápido)"),
    sin_alcance: bool = typer.Option(False, "--sin-alcance", help="No calcular el alcance desde entradas públicas"),
    sin_validaciones: bool = typer.Option(False, "--sin-validaciones",
                                          help="No descartar flujos con una validación reconocida (is_numeric, listas permitidas…)"),
    as_json: bool = typer.Option(False, "--json", help="Salida JSON"),
):
    """Analiza un proyecto, lo cruza con sus vulnerabilidades ya publicadas y guarda los candidatos."""
    cfg, store = _store()
    started = datetime.now()
    detectors = []
    if cfg.semgrep:
        detectors.append(SemgrepDetector(cfg.semgrep_extra))
        if cfg.entre_archivos and not sin_entre_archivos:
            detectors.append(InterfileDetector())
    if cfg.secretos:
        detectors.append(SecretsDetector())
    if cfg.osv and not no_osv:
        detectors.append(OSVDetector())

    raw, errors = [], []
    with checkout(target, ref=ref, keep=keep) as (path, info):
        for d in detectors:
            with console.status(f"Ejecutando detector [bold]{d.name}[/bold] sobre {info.name}…"):
                try:
                    raw += d.scan(path)
                except Exception as e:  # un detector caído no debe botar el escaneo
                    errors.append(f"{d.name}: {e}")
        findings, discarded = triage.run(raw, cfg.excluir)
        validated: list = []
        if cfg.validaciones and not sin_validaciones:
            try:
                findings, validated = validation_mod.apply(findings, path)
            except Exception as e:
                errors.append(f"validaciones: {type(e).__name__}: {str(e)[:160]}")
        reach_stats: dict[str, int] = {}
        if cfg.alcance and not sin_alcance:
            with console.status("Buscando entradas públicas y calculando el alcance de cada hallazgo…"):
                try:
                    reach_stats = reach_mod.annotate(findings, path)
                except Exception as e:
                    errors.append(f"alcance: {type(e).__name__}: {str(e)[:160]}")
            # dentro de cada severidad, lo público primero
            findings.sort(key=lambda f: (f.known_vulnerability, triage.SEVERITY_ORDER[f.severity],
                                         REACH_ORDER.get(f.reach.estado if f.reach else "", 4),
                                         triage.CONF_ORDER[f.confidence]))
        result = ScanResult(project=info, started=started, finished=datetime.now(),
                            detectors=[d.name for d in detectors], findings=findings,
                            discarded=discarded, errors=errors, validated=validated)
        if cfg.cruzar_conocidas and not no_cruzar:
            _cross_known(result, path, cfg, refrescar, sin_historial)
        result.finished = datetime.now()
        saved = store.save_scan(result)

    if sarif_out:
        sarif_out.write_text(json.dumps(sarif.build(result), indent=2, ensure_ascii=False))
    if as_json:
        print(result.model_dump_json(indent=2))
        return
    _print_findings(result)
    for e in result.errors:
        console.print(f"[red]Error[/red] {e.splitlines()[0]}")
    console.print(f"\nGuardado en {saved.relative_to(cfg.root) if saved.is_relative_to(cfg.root) else saved}")
    if sarif_out:
        console.print(f"SARIF: {sarif_out}")
    console.print("Siguiente paso: [bold]hallazgo triage[/bold] para confirmar o descartar candidatos.")


def _cross_known(result: ScanResult, path: Path, cfg, refresh: bool, sin_historial: bool = False) -> None:
    """Descarga los avisos publicados del proyecto y marca los hallazgos que coinciden."""
    repo = known_mod.repo_from(result.project.source, path)
    with console.status("Buscando vulnerabilidades ya publicadas del proyecto (GitHub, OSV, NVD)…"):
        advisories, errs, notes = known_mod.collect(repo, path, result.project.commit, cfg.data_dir / "cache",
                                                    refresh, history=cfg.historial_git and not sin_historial)
        result.known_notes = notes
        known_mod.match(result.findings, advisories, prefix=known_mod.repo_prefix(path))
        if repo:
            try:
                result.latest_commit = known_mod.remote_head(repo)
            except Exception:
                pass
    result.known_checked = True
    result.known_advisories = len(advisories)
    result.known_failed = sorted({e.split(":")[0] for e in errs})
    result.errors += [f"conocidas/{e}" for e in errs]
    if repo is None:
        result.known_note = ("La carpeta no es un repositorio git con remoto 'origin', así que no se consultaron "
                             "GitHub ni NVD (solo OSV por paquete, si el proyecto publica uno). Para un cruce completo, "
                             "escanea la URL del repositorio.")


def _findings_table(items: list[tuple[int, "Finding"]], with_known: bool) -> Table:
    t = Table(show_lines=with_known)
    for col in ("#", "Severidad", "Confianza", "CWE"):
        t.add_column(col, no_wrap=True)
    with_reach = any(f.reach for _, f in items)
    if with_reach:
        t.add_column("Alcance", no_wrap=True)
    t.add_column("Regla", overflow="fold")
    t.add_column("Ubicación", overflow="fold")
    if with_known:
        t.add_column("Aviso publicado", overflow="fold")
    for i, f in items:
        row = [str(i), f"[{SEV_STYLE[f.severity.value]}]{f.severity.value}[/]", f.confidence.value, ",".join(f.cwe)]
        if with_reach:
            row.append(REACH_LABEL.get(f.reach.estado, "—") if f.reach else "[dim]—[/dim]")
        row += [f.rule_id, f"{f.location.path}:{f.location.start_line}"]
        if with_known:
            lines = []
            for m in f.known_matches:
                tag = "[bold red]probable[/]" if m.level == "probable" else "[yellow]posible[/]"
                ident = m.cve or m.advisory_id
                extra = " [red](afecta a esta versión)[/]" if m.affects_analyzed else ""
                lines.append(f"{tag} {ident}{extra}\n[dim]{'; '.join(m.reasons)}[/dim]")
            row.append("\n".join(lines))
        t.add_row(*row)
    return t


def _print_findings(result: ScanResult) -> None:
    iac = [f for f in result.findings if not f.known_vulnerability and f.categoria == "iac"]
    new = [f for f in result.findings if not f.known_vulnerability and f.categoria != "iac"]
    known = [f for f in result.findings if f.known_vulnerability]
    matched = [(i, f) for i, f in enumerate(new, 1) if f.known_matches]
    unmatched = [(i, f) for i, f in enumerate(new, 1) if not f.known_matches]
    head = (f"Proyecto: [bold]{result.project.name}[/bold]  commit: {(result.project.commit or '—')[:12]}\n"
            f"Candidatos: [bold]{len(new)}[/bold]   "
            + (f"Configuración (IaC): {len(iac)}   " if iac else "")
            + f"Dependencias con CVE conocido: {len(known)}   "
            f"Descartados por triage: {result.discarded}"
            + (f"\nValidados en el código: {len(result.validated)} [dim](descartados; ver con hallazgo hallazgos --validados)[/dim]"
               if result.validated else ""))
    if result.known_checked:
        head += (f"\nAvisos publicados del proyecto: {result.known_advisories}   "
                 f"Posiblemente ya conocidos: [yellow]{len(matched)}[/yellow]   "
                 f"Sin antecedentes: [bold green]{len(unmatched)}[/bold green]")
    reached = [f.reach.estado for f in new if f.reach]
    if reached:
        from collections import Counter
        c = Counter(reached)
        head += (f"\nAlcance: [bold red]{c.get('publica', 0)} públicos[/]   "
                 f"[yellow]{c.get('autenticada', 0)} con login[/]   {c.get('sin_entrada', 0)} sin entrada reconocida"
                 + (f"   {c['desconocido']} sin entradas en el proyecto" if c.get("desconocido") else ""))
    console.print(Panel(head, title="Resultado"))
    if result.known_note:
        console.print(f"[dim]Nota: {result.known_note}[/dim]")
    for n in result.known_notes:
        console.print(f"[dim]Nota: {n}[/dim]")
    if result.known_failed:
        console.print(Panel(
            "No se pudo consultar: [bold]" + ", ".join(result.known_failed) + "[/bold]. "
            "El cuadro «Sin antecedentes» puede incluir fallas ya publicadas. Revisa tu conexión "
            "(o exporta GITHUB_TOKEN si llegaste al límite de GitHub) y repite con [bold]--refrescar[/bold].",
            title="Cruce incompleto", border_style="red"))
    if (result.latest_commit and result.project.commit
            and result.latest_commit != result.project.commit):
        console.print(Panel(
            f"Analizaste el commit {result.project.commit[:12]}, pero la rama principal del proyecto está en "
            f"{result.latest_commit[:12]}. Una falla encontrada en una versión antigua puede estar ya corregida: "
            "antes de reportar, confirma que sigue presente en la versión más reciente.",
            title="Versión desactualizada", border_style="yellow"))

    if not result.known_checked:
        if new:
            console.print(_findings_table(list(enumerate(new, 1)), False))
    else:
        if matched:
            console.print("\n[bold yellow]Cuadro 1 · Posiblemente ya conocidos[/bold yellow] "
                          "[dim]— revisa el aviso antes de descartar: una corrección incompleta sí es un hallazgo nuevo[/dim]")
            console.print(_findings_table(matched, True))
        console.print("\n[bold green]Cuadro 2 · Sin antecedentes conocidos[/bold green] "
                      "[dim]— no coinciden con ningún aviso publicado; pueden existir reportes privados aún no divulgados[/dim]")
        if unmatched:
            console.print(_findings_table(unmatched, False))
        else:
            console.print("[dim](ninguno)[/dim]")
    if iac:
        console.print("\n[bold cyan]Configuración de despliegue (IaC)[/bold cyan] "
                      "[dim]— Dockerfile, docker-compose y Kubernetes. Solo es material para un CVE si es la "
                      "configuración oficial que el proyecto publica y deja expuesto a quien la usa tal cual[/dim]")
        console.print(_findings_table(list(enumerate(iac, len(new) + 1)), False))
    if known:
        console.print(f"\n[dim]{len(known)} dependencias con vulnerabilidades ya publicadas "
                      "(no son material para un CVE nuevo; avisa al mantenedor que actualice).[/dim]")


@app.command("hallazgos")
def list_findings(
    validados: bool = typer.Option(False, "--validados",
                                   help="Mostrar los flujos descartados porque el código valida la entrada"),
):
    """Muestra los candidatos del último escaneo."""
    _, store = _store()
    last = store.last_scan()
    if not last:
        console.print("No hay escaneos todavía. Usa [bold]hallazgo scan[/bold].")
        raise typer.Exit(1)
    if validados:
        _print_validated(last)
        return
    _print_findings(last)


def _print_validated(result: ScanResult) -> None:
    if not result.validated:
        console.print("Ningún flujo se descartó por validación en el último escaneo.")
        return
    console.print(f"[bold]{len(result.validated)} flujos descartados porque el código valida la entrada[/bold] "
                  "[dim]— revisa que la validación de verdad cubra el caso; si no, repite con --sin-validaciones[/dim]")
    t = Table(show_lines=True)
    t.add_column("#", no_wrap=True)
    t.add_column("Regla", overflow="fold")
    t.add_column("Ubicación", overflow="fold")
    t.add_column("Validación reconocida", overflow="fold")
    for i, f in enumerate(result.validated, 1):
        t.add_row(str(i), f.rule_id, f"{f.location.path}:{f.location.start_line}", f.validacion or "")
    console.print(t)


def _reach_text(r) -> str:
    camino = (" → ".join(r.cadena) + " → aquí") if r.cadena else ""
    if r.estado == "publica":
        return (f"[bold red]Alcance: accesible SIN autenticación[/] desde {r.entrada}"
                + (f"\n  camino: {camino}" if camino else "") + f"\n  [dim]{r.evidencia}[/dim]")
    if r.estado == "autenticada":
        return (f"[yellow]Alcance: requiere iniciar sesión[/] — entrada {r.entrada} ({r.evidencia})"
                + (f"\n  camino: {camino}" if camino else ""))
    if r.estado == "sin_entrada":
        return "[dim]Alcance: ninguna entrada reconocida llega a este código (puede no usarse, o la entrada no se reconoció)[/dim]"
    return f"[dim]Alcance: {r.evidencia}[/dim]"


@app.command("triage")
def triage_cmd(
    todos: bool = typer.Option(False, "--todos", help="Incluir confianza baja"),
    clasico: bool = typer.Option(False, "--clasico", help="Preguntas una a una en vez de la interfaz de terminal"),
):
    """Revisa los candidatos: confirmar, descartar o saltar (interfaz de terminal; --clasico para preguntas)."""
    cfg, store = _store()
    last = store.last_scan()
    if not last:
        console.print("No hay escaneos todavía.")
        raise typer.Exit(1)
    if not clasico:
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            console.print("[dim]La terminal no es interactiva: uso el triage clásico.[/dim]")
        else:
            try:
                from . import tui
            except ImportError:
                console.print("[yellow]Falta Textual (pipx install --force . lo instala). Uso el triage clásico.[/yellow]")
            else:
                tui.run(store, cfg, last, todos)
                console.print("Siguiente paso: [bold]hallazgo status[/bold] para ver los casos, y "
                              "[bold]hallazgo cvss <ID>[/bold] / [bold]hallazgo report <ID>[/bold].")
                return
    discarded = store.discarded()
    pending = [f for f in last.findings if not f.known_vulnerability
               and (todos or f.confidence.value != "baja")
               and f.fingerprint not in discarded and not store.has_case_for(f.fingerprint)]
    if not pending:
        console.print("No hay candidatos pendientes. Prueba con [bold]--todos[/bold].")
        return
    # Primero los que no coinciden con ningún aviso publicado: son los candidatos a falla nueva
    pending.sort(key=triage_ops.sort_key)
    console.print(f"{len(pending)} candidatos. Responde [bold]c[/bold]=confirmar, [bold]d[/bold]=descartar, "
                  "[bold]s[/bold]=saltar, [bold]q[/bold]=salir.\n")
    for i, f in enumerate(pending, 1):
        lang = Path(f.location.path).suffix.lstrip(".") or "text"
        body = (f"[bold]{f.title}[/bold]\n{f.description}\n\n"
                f"CWE: {', '.join(f.cwe) or '—'}   severidad: {f.severity.value}   confianza: {f.confidence.value}\n"
                f"{f.location.path}:{f.location.start_line}")
        if f.triage_notes:
            body += "\n[dim]" + " ".join(f.triage_notes) + "[/dim]"
        if f.reach:
            body += "\n\n" + _reach_text(f.reach)
        if f.known_matches:
            body += "\n\n[bold yellow]Posiblemente ya conocido:[/bold yellow]"
            for m in f.known_matches:
                extra = " [red]— afecta a la versión analizada[/red]" if m.affects_analyzed else ""
                body += (f"\n  • {m.level}: {m.cve or m.advisory_id}{extra}\n    {'; '.join(m.reasons)}"
                         f"\n    {m.url}")
        elif last.known_checked:
            body += "\n\n[green]Sin antecedentes: no coincide con avisos publicados del proyecto.[/green]"
        console.print(Panel(body, title=f"{i}/{len(pending)} · {f.rule_id}"))
        if f.location.snippet:
            console.print(Syntax(f.location.snippet, lang, line_numbers=True,
                                 start_line=max(f.location.start_line, 1), word_wrap=True))
        ans = Prompt.ask("¿Es una falla real?", choices=["c", "d", "s", "q"], default="s")
        if ans == "q":
            break
        if ans == "d":
            motivo = Prompt.ask("Motivo (opcional)", default="")
            triage_ops.discard(store, f, motivo)
        if ans == "c":
            case = triage_ops.confirm(store, cfg, last, f)
            console.print(f"[green]Caso creado:[/green] {case.id}\n")
    console.print("Siguiente paso: [bold]hallazgo cvss <ID>[/bold], [bold]hallazgo editar <ID>[/bold] y "
                  "[bold]hallazgo report <ID>[/bold].")


@app.command()
def cvss(case_id: str):
    """Asistente para calcular la severidad CVSS 4.0 de un caso."""
    _, store = _store()
    case = store.load_case(case_id)
    defaults = {}
    r = case.finding.reach
    if r and r.estado in ("publica", "autenticada") and not case.cvss_vector:
        defaults = {"AV": "N", "PR": "N" if r.estado == "publica" else "L"}
        console.print(f"[dim]Valores sugeridos por el alcance ({r.estado}, {r.entrada}): "
                      f"AV={defaults['AV']}, PR={defaults['PR']}[/dim]\n")
    vector, score, sev = cvss_wizard.ask(console, case.cvss_vector, defaults)
    case.cvss_vector, case.cvss_score, case.cvss_severity = vector, score, sev
    case.log("Severidad CVSS 4.0 calculada", f"{score} {vector}")
    store.save_case(case)


@app.command()
def editar(
    case_id: str,
    impacto: Optional[str] = typer.Option(None, help="Qué puede lograr un atacante"),
    reproduccion: Optional[str] = typer.Option(None, help="Pasos para reproducir (o @archivo.md)"),
    afectadas: Optional[str] = typer.Option(None, help="Versiones afectadas, ej. '<= 4.2.1'"),
    corregida: Optional[str] = typer.Option(None, help="Primera versión corregida"),
    fabricante: Optional[str] = typer.Option(None, help="Fabricante o mantenedor"),
    titulo: Optional[str] = typer.Option(None, help="Título del reporte"),
    dias: Optional[int] = typer.Option(None, help="Plazo de divulgación en días"),
):
    """Completa los campos del reporte de un caso."""
    _, store = _store()
    case = store.load_case(case_id)

    def val(v: Optional[str]) -> Optional[str]:
        if v and v.startswith("@"):
            return Path(v[1:]).read_text()
        return v

    if impacto: case.impact = val(impacto)
    if reproduccion: case.reproduction = val(reproduccion)
    if afectadas: case.versions_affected = afectadas
    if corregida: case.version_fixed = corregida
    if fabricante: case.project.vendor = fabricante
    if titulo: case.finding.title = titulo
    if dias: case.disclosure_days = dias
    store.save_case(case)
    console.print(f"[green]Actualizado[/green] {case_id}. Archivo: {store.case_path(case_id)}")


@app.command()
def report(
    case_id: str,
    lang: str = typer.Option(None, "--lang", help="es | en"),
    out: Optional[Path] = typer.Option(None, "--out", help="Archivo de salida (.md)"),
):
    """Genera el reporte para el mantenedor (Markdown)."""
    cfg, store = _store()
    case = store.load_case(case_id)
    text = cvd_report.render(case, lang or cfg.idioma, cfg.credito)
    if out:
        out.write_text(text)
        console.print(f"[green]Reporte escrito en[/green] {out}")
    else:
        print(text)


@app.command()
def cve(case_id: str, out: Optional[Path] = typer.Option(None, "--out", help="Archivo .json")):
    """Genera un borrador de registro CVE JSON 5.1 para entregar al CNA."""
    _, store = _store()
    case = store.load_case(case_id)
    data = json.dumps(cve_json.build(case), indent=2, ensure_ascii=False)
    if out:
        out.write_text(data)
        console.print(f"[green]Borrador CVE escrito en[/green] {out}")
    else:
        print(data)


@app.command()
def status(
    case_id: Optional[str] = typer.Argument(None),
    set_: Optional[CaseStatus] = typer.Option(None, "--set", help="Nuevo estado"),
    via: Optional[str] = typer.Option(None, "--via", help="Canal usado (correo, GHSA, HackerOne…)"),
    nota: str = typer.Option("", "--nota", help="Nota para el timeline"),
    cve_id: Optional[str] = typer.Option(None, "--cve", help="ID CVE asignado"),
    force: bool = typer.Option(False, "--force", help="Permite publicar antes de la fecha acordada"),
):
    """Sin ID: tabla de todos los casos. Con ID y --set: actualiza el estado y el timeline."""
    _, store = _store()
    if case_id is None:
        cases = store.all_cases()
        if not cases:
            console.print("No hay casos todavía.")
            return
        t = Table(title="Casos de divulgación")
        for col in ("ID", "Proyecto", "Estado", "CVSS", "Reportado", "Publicar el", "Días", "Aviso"):
            t.add_column(col)
        for c in cases:
            left = c.days_left()
            aviso = ""
            if c.status == CaseStatus.reported and c.reported_on:
                elapsed = (date.today() - c.reported_on).days
                due = [d for d in FOLLOW_UPS if elapsed >= d]
                if due:
                    aviso = f"Seguimiento ({max(due)} días sin respuesta)"
                if elapsed >= 30:
                    aviso = "Escalar a CERT/CC o CSIRT Nacional"
            t.add_row(c.id, c.project.name, c.status.value, str(c.cvss_score or "—"),
                      str(c.reported_on or "—"), str(c.disclosure_date or "—"),
                      "—" if left is None else str(left), aviso)
        console.print(t)
        return

    case = store.load_case(case_id)
    if set_:
        if set_ == CaseStatus.published and (case.days_left() or 0) > 0 and case.status != CaseStatus.fixed and not force:
            console.print("[red]Faltan días para la fecha acordada y no hay parche.[/red] Usa --force con --nota para justificarlo.")
            raise typer.Exit(1)
        if set_ == CaseStatus.reported and not case.reported_on:
            case.reported_on = date.today()
        if via:
            case.reported_via = via
        if cve_id:
            case.cve_id = cve_id
        case.status = set_
        case.log(f"Estado: {set_.value}", " ".join(x for x in [nota, f"vía {via}" if via else ""] if x))
        store.save_case(case)
    console.print(Panel(
        f"Estado: [bold]{case.status.value}[/bold]\nReportado: {case.reported_on or '—'} {('vía ' + case.reported_via) if case.reported_via else ''}\n"
        f"Divulgación: {case.disclosure_date or '—'}  CVE: {case.cve_id or '—'}\n\n" +
        "\n".join(f"{e.when:%Y-%m-%d %H:%M}  {e.event}  {e.note}" for e in case.timeline),
        title=case.id))


@app.command("conocidas")
def conocidas(
    target: str = typer.Argument(..., help="URL del repositorio o carpeta local con git"),
    desde: Optional[int] = typer.Option(None, "--desde", help="Solo avisos publicados desde este año, ej. 2024"),
    cwe: Optional[str] = typer.Option(None, "--cwe", help="Solo este tipo de falla, ej. CWE-89 o 89"),
    todos: bool = typer.Option(False, "--todos", help="Listar todos los avisos (por defecto, los 25 más recientes)"),
    archivos: bool = typer.Option(False, "--archivos", help="Mostrar los archivos que cambió cada corrección"),
    out: Optional[Path] = typer.Option(None, "--out", help="Guardar la lista completa en Markdown (.md)"),
    refrescar: bool = typer.Option(False, "--refrescar", help="Ignorar la caché (24 h)"),
    sin_historial: bool = typer.Option(False, "--sin-historial", help="No usar el historial de git"),
    as_json: bool = typer.Option(False, "--json", help="Salida JSON"),
):
    """Lista las vulnerabilidades ya publicadas de un proyecto, antes de analizarlo."""
    from collections import Counter

    from .source import is_url
    cfg = load_config()
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    history = cfg.historial_git and not sin_historial

    def run(path, commit, source):
        repo = known_mod.repo_from(source, path)
        with console.status("Consultando GitHub, OSV y NVD, y revisando el historial de git…"):
            return (repo, *known_mod.collect(repo, path, commit, cfg.data_dir / "cache", refrescar,
                                             with_files=True, history=history))

    if is_url(target):
        repo, advisories, errs, notes = run(None, None, target)
    else:
        with checkout(target) as (path, info):
            repo, advisories, errs, notes = run(path, info.commit, info.source)

    advisories.sort(key=lambda a: a.published, reverse=True)
    if as_json:
        print(json.dumps([a.model_dump() for a in advisories], indent=2, ensure_ascii=False))
        return

    total = len(advisories)
    sel = advisories
    if desde:
        sel = [a for a in sel if a.published[:4].isdigit() and int(a.published[:4]) >= desde]
    if cwe:
        want = cwe.upper() if cwe.upper().startswith("CWE-") else f"CWE-{cwe}"
        sel = [a for a in sel if want in a.cwe]

    # --- resumen
    name = repo.slug if repo else target
    with_fix = sum(1 for a in advisories if a.fix_commits)
    with_cwe = sum(1 for a in advisories if a.cwe)
    from_hist = sum(1 for a in advisories if "historial" in a.fix_evidence and "aviso" not in a.fix_evidence)
    by_src = Counter(a.source for a in advisories)
    pct = (lambda n: f"{(100 * n // total) if total else 0} %")
    head = (f"[bold]{name}[/bold]: {total} avisos publicados  "
            f"({', '.join(f'{v} {k}' for k, v in by_src.most_common())})\n"
            f"Con commit de corrección: [bold]{with_fix}[/bold] ({pct(with_fix)})"
            + (f", {from_hist} encontrados en el historial de git" if from_hist else "")
            + f"   Con CWE: {with_cwe} ({pct(with_cwe)})")
    console.print(Panel(head, title="Vulnerabilidades conocidas"))

    if advisories:
        years = Counter(a.published[:4] for a in advisories if a.published[:4].isdigit())
        top = Counter(c for a in advisories for c in a.cwe).most_common(6)
        ty = Table(title="Por año", show_header=False, box=None, padding=(0, 2))
        for y in sorted(years, reverse=True)[:6]:
            ty.add_row(y, str(years[y]), "▇" * max(1, round(20 * years[y] / max(years.values()))))
        tc = Table(title="Tipos de falla más frecuentes", show_header=False, box=None, padding=(0, 2))
        for c, n in top:
            tc.add_row(c, str(n), CWE_NAMES.get(c, ""))
        from rich.columns import Columns
        console.print(Columns([ty, tc], padding=(0, 6)))

    # --- lista
    shown = sel if (todos or out) else sel[:25]
    t = Table(show_lines=False, expand=False)
    t.add_column("Publicado", no_wrap=True)
    t.add_column("ID", no_wrap=True)
    t.add_column("CWE", no_wrap=True)
    t.add_column("Resumen", overflow="ellipsis", no_wrap=True, max_width=34 if archivos else 60)
    t.add_column("Commit", no_wrap=True)
    if archivos:
        t.add_column("Archivos corregidos", overflow="fold", min_width=34)
    for a in shown:
        mark = ("[green]✓ " + "+".join(a.fix_evidence) + "[/green]") if a.fix_commits else "[dim]—[/dim]"
        row = [a.published or "—", a.cve or a.id, ",".join(a.cwe[:2]) or "—", (a.summary or a.details).replace("\n", " "), mark]
        if archivos:
            row.append("\n".join(a.fixed_files[:3]) + (f"\n… y {len(a.fixed_files) - 3} más" if len(a.fixed_files) > 3 else ""))
        t.add_row(*row)
    if not out:
        console.print(t)
        if len(sel) > len(shown):
            console.print(f"[dim]Mostrando {len(shown)} de {len(sel)}. Usa --todos, --desde AÑO o --cwe CWE-89, "
                          "o guarda la lista completa con --out avisos.md[/dim]")
    else:
        lines = [f"# Vulnerabilidades publicadas de {name}", "",
                 f"{total} avisos · {with_fix} con commit de corrección · {with_cwe} con CWE", "",
                 "| Publicado | ID | Alias | CWE | Resumen | Commit | Archivos corregidos |",
                 "| --- | --- | --- | --- | --- | --- | --- |"]
        esc = lambda x: str(x).replace("|", "\\|").replace("\n", " ")
        for a in shown:
            link = f"[{a.cve or a.id}]({a.url})" if a.url else (a.cve or a.id)
            alias = ", ".join(x for x in [a.id, *a.aliases] if x != (a.cve or a.id))
            commits = ", ".join(c[:10] for c in a.fix_commits[:3]) or "—"
            lines.append(f"| {a.published or '—'} | {link} | {esc(alias)} | {', '.join(a.cwe) or '—'} | "
                         f"{esc((a.summary or a.details)[:160])} | {commits} | {esc(', '.join(a.fixed_files[:6]))} |")
        out.write_text("\n".join(lines) + "\n")
        console.print(f"[green]Lista completa ({len(shown)} avisos) guardada en[/green] {out}")

    for n in notes:
        console.print(f"[dim]Nota: {n}[/dim]")
    for e in errs:
        console.print(f"[red]Error[/red] {e.splitlines()[0]}")
    if errs:
        console.print("[yellow]La lista puede estar incompleta: alguna fuente no respondió. Revisa tu conexión, "
                      "configura GITHUB_TOKEN / NVD_API_KEY y repite con --refrescar.[/yellow]")
    if not advisories and not errs:
        console.print("No se encontraron avisos publicados. Eso no garantiza que no existan: "
                      "revisa también la pestaña Security del repositorio y cve.org.")


@app.command("contacto")
def contacto(target: str = typer.Argument(..., help="Carpeta local o URL de git")):
    """Busca el canal de reporte de seguridad (SECURITY.md, security.txt, GitHub Advisories)."""
    with checkout(target) as (path, info):
        found = contact.find(path, info.source)
    if not any([found["archivos"], found["github_advisory"]]):
        console.print("No se encontró política de seguridad. Revisa el README o escribe a los mantenedores "
                      "pidiendo un canal privado, sin incluir detalles de la falla.")
        return
    for k, v in found.items():
        if v:
            console.print(f"[bold]{k}[/bold]: {v}")


if __name__ == "__main__":
    app()
