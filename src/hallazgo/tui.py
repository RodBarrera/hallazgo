"""Interfaz de triage en la terminal (Textual).

A la izquierda, la lista de candidatos del último escaneo; a la derecha, el detalle del seleccionado: descripción,
código con contexto, alcance, validaciones y avisos publicados que podrían coincidir. Las decisiones se guardan
al momento en .hallazgo/ (casos y descartados), igual que en el triage clásico, y se pueden deshacer.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path

from rich.console import Group
from rich.syntax import Syntax
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Footer, Header, Input, Label, Static

from . import __estado__, __version__, triage_ops
from .config import Config
from .models import Finding, ScanResult
from .store import Store

SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
REACH_TEXT = {"publica": ("pública", "bold red"), "autenticada": ("con login", "yellow"),
              "sin_entrada": ("sin entrada", "dim"), "desconocido": ("?", "dim")}
STATE_TEXT = {"pendiente": ("·", "dim"), "confirmado": ("✔", "bold green"), "descartado": ("✗", "red")}
LEXERS = {".py": "python", ".php": "php", ".js": "javascript", ".ts": "typescript", ".go": "go", ".java": "java",
          ".yml": "yaml", ".yaml": "yaml", ".xml": "xml", ".inc": "php", ".phtml": "php"}
CONTEXT = 8
SORTS = [("prioridad", triage_ops.sort_key),
         ("archivo", lambda f: (f.location.path, f.location.start_line)),
         ("regla", lambda f: (f.rule_id, f.location.path, f.location.start_line))]


def _short(path: str, line: int, width: int = 34) -> str:
    """Ruta abreviada: conserva la primera carpeta y el final (vulnerabilities/…/exec/source:0)."""
    full = f"{path}:{line}"
    if len(full) <= width:
        return full
    parts = path.split("/")
    for keep in range(len(parts) - 1, 0, -1):
        cand = f"{parts[0]}/…/{'/'.join(parts[-keep:])}:{line}"
        if len(cand) <= width:
            return cand
    return f"…/{parts[-1]}:{line}"


def _lexer(path: str) -> str:
    p = Path(path)
    if p.name.startswith(("Dockerfile", "Containerfile")) or p.suffix == ".dockerfile":
        return "docker"
    return LEXERS.get(p.suffix.lower(), "text")


class TextoScreen(ModalScreen[str | None]):
    """Diálogo de una línea (motivo del descarte, búsqueda)."""

    BINDINGS = [Binding("escape", "cancelar", "Cancelar")]

    def __init__(self, titulo: str, ayuda: str, valor: str = ""):
        super().__init__()
        self.titulo, self.ayuda, self.valor = titulo, ayuda, valor

    def compose(self) -> ComposeResult:
        with Vertical(id="dialogo"):
            yield Label(f"[b]{self.titulo}[/b]")
            yield Input(value=self.valor, placeholder=self.ayuda, id="texto")
            yield Label("[dim]Enter: aceptar · Esc: cancelar[/dim]")

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.dismiss(event.value)

    def action_cancelar(self) -> None:
        self.dismiss(None)


class TriageApp(App):
    """Triage de los candidatos del último escaneo."""

    TITLE = f"Hallazgo {__version__} ({__estado__}) · triage"
    CSS = """
    #barra { height: 1; padding: 0 1; background: $boost; }
    #cuerpo { height: 1fr; }
    #lista { width: 55%; }
    #detalle { width: 1fr; padding: 0 1; border-left: tall $primary; }
    TextoScreen { align: center middle; }
    #dialogo { width: 80; height: auto; padding: 1 2; border: thick $accent; background: $surface; }
    """
    BINDINGS = [
        Binding("c", "confirmar", "Confirmar"),
        Binding("d", "descartar", "Descartar"),
        Binding("s", "siguiente", "Saltar"),
        Binding("u", "deshacer", "Deshacer"),
        Binding("e", "editor", "Abrir en editor"),
        Binding("slash", "buscar", "Buscar"),
        Binding("t", "baja", "Confianza baja"),
        Binding("i", "iac", "IaC"),
        Binding("r", "resueltos", "Resueltos"),
        Binding("o", "orden", "Orden"),
        Binding("q", "quit", "Salir"),
    ]

    def __init__(self, store: Store, cfg: Config, scan: ScanResult, todos: bool = False):
        super().__init__()
        self.store, self.cfg, self.scan = store, cfg, scan
        self.findings = {f.fingerprint: f for f in triage_ops.candidates(scan)}
        discarded = store.discarded()
        cases = {c.finding.fingerprint: c.id for c in store.all_cases()}
        self.states: dict[str, tuple[str, str]] = {
            fp: ("descartado", "") if fp in discarded else ("confirmado", cases[fp]) if fp in cases else ("pendiente", "")
            for fp in self.findings}
        self.touched: set[str] = set()        # resueltos en esta sesión (siguen a la vista)
        self.undo: list[tuple[str, str, str]] = []
        self.show_low, self.show_iac, self.show_resolved = todos, True, False
        self.query_text = ""
        self.sort_idx = 0
        local = Path(scan.project.source)
        self.source_root = local if local.is_dir() else None

    # ------------------------------------------------------------------ armado
    def compose(self) -> ComposeResult:
        yield Header()
        yield Static(id="barra")
        with Horizontal(id="cuerpo"):
            yield DataTable(id="lista", cursor_type="row", zebra_stripes=True)
            with VerticalScroll(id="detalle"):
                yield Static(id="ficha")
        yield Footer()

    def on_mount(self) -> None:
        commit = (self.scan.project.commit or "")[:12]
        self.sub_title = f"{self.scan.project.name}" + (f" @ {commit}" if commit else "")
        t = self.query_one(DataTable)
        t.add_column("", key="estado", width=2)
        t.add_column("Sev.", key="sev")
        t.add_column("Conf.", key="conf")
        t.add_column("Alcance", key="alcance")
        t.add_column("Regla", key="regla")
        t.add_column("Archivo", key="ubicacion")
        t.add_column("Carpeta", key="carpeta")
        self.refresh_table()
        t.focus()

    def visible(self) -> list[Finding]:
        out = []
        for fp, f in self.findings.items():
            st = self.states[fp][0]
            if st != "pendiente" and fp not in self.touched and not self.show_resolved:
                continue
            if f.confidence.value == "baja" and not self.show_low and fp not in self.touched:
                continue
            if f.categoria == "iac" and not self.show_iac:
                continue
            if self.query_text:
                hay = f"{f.rule_id} {f.title} {f.location.path} {' '.join(f.cwe)}".lower()
                if self.query_text.lower() not in hay:
                    continue
            out.append(f)
        return sorted(out, key=SORTS[self.sort_idx][1])

    def refresh_table(self, keep: str | None = None) -> None:
        t = self.query_one(DataTable)
        keep = keep or self.current_fp()
        t.clear()
        rows = self.visible()
        for f in rows:
            t.add_row(*self.cells(f), key=f.fingerprint)
        if rows:
            keys = [f.fingerprint for f in rows]
            t.move_cursor(row=keys.index(keep) if keep in keys else 0)
        self.refresh_bar()
        self.show_detail(self.current_fp())

    def cells(self, f: Finding) -> list:
        st, case_id = self.states[f.fingerprint]
        mark, style = STATE_TEXT[st]
        r = REACH_TEXT.get(f.reach.estado, ("—", "dim")) if f.reach else ("—", "dim")
        regla = f.rule_id + (" ⚑" if f.known_matches else "")
        return [Text(mark, style=style), Text(f.severity.value, style=SEV_STYLE.get(f.severity.value, "")),
                f.confidence.value, Text(r[0], style=r[1]), regla, f"{Path(f.location.path).name}:{f.location.start_line}",
                Text(_short(str(Path(f.location.path).parent), 0)[:-2] if "/" in f.location.path else "", style="dim")]

    def refresh_bar(self) -> None:
        counts = {"pendiente": 0, "confirmado": 0, "descartado": 0}
        for st, _ in self.states.values():
            counts[st] += 1
        filtros = [("baja", self.show_low), ("IaC", self.show_iac), ("resueltos", self.show_resolved)]
        txt = (f"[b]{counts['pendiente']}[/b] pendientes · [green]{counts['confirmado']} confirmados[/green] · "
               f"[red]{counts['descartado']} descartados[/red]   │  mostrando {len(self.visible())}  │  "
               + "  ".join(f"[{'b' if on else 'dim'}]{name}: {'sí' if on else 'no'}[/]" for name, on in filtros)
               + f"  │  orden: {SORTS[self.sort_idx][0]}"
               + (f"  │  búsqueda: «{self.query_text}»" if self.query_text else ""))
        self.query_one("#barra", Static).update(txt)

    # ------------------------------------------------------------------ detalle
    def current_fp(self) -> str | None:
        t = self.query_one(DataTable)
        if t.row_count == 0:
            return None
        try:
            return t.coordinate_to_cell_key(t.cursor_coordinate).row_key.value
        except Exception:
            return None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self.show_detail(event.row_key.value if event.row_key else None)

    def show_detail(self, fp: str | None) -> None:
        ficha = self.query_one("#ficha", Static)
        if not fp or fp not in self.findings:
            ficha.update(Text("No hay candidatos con estos filtros. Prueba t (confianza baja), r (resueltos) o "
                              "/ (borrar la búsqueda).", style="dim"))
            return
        f = self.findings[fp]
        st, case_id = self.states[fp]
        parts: list = []
        head = Text()
        head.append(f"{f.title}\n", style="bold")
        head.append(f"{f.rule_id}  ·  {', '.join(f.cwe) or 'sin CWE'}  ·  ", style="dim")
        head.append(f.severity.value, style=SEV_STYLE.get(f.severity.value, ""))
        head.append(f"  ·  confianza {f.confidence.value}\n", style="dim")
        head.append(f"{f.location.path}:{f.location.start_line}\n", style="cyan")
        if st == "confirmado":
            head.append(f"✔ Confirmado: caso {case_id}. Sigue con: hallazgo cvss {case_id}\n", style="bold green")
        elif st == "descartado":
            head.append("✗ Descartado (u para deshacer)\n", style="red")
        parts.append(head)
        parts.append(Text(f.description.strip() + "\n"))
        parts.append(self.code(f))
        if f.reach:
            r = f.reach
            txt = Text("\nAlcance: ", style="bold")
            if r.estado == "publica":
                txt.append("accesible SIN autenticación", style="bold red")
            elif r.estado == "autenticada":
                txt.append("requiere iniciar sesión", style="yellow")
            else:
                txt.append("ninguna entrada reconocida llega a este código" if r.estado == "sin_entrada"
                           else r.evidencia, style="dim")
            if r.entrada:
                txt.append(f"\n  entrada: {r.entrada}")
            if r.cadena:
                txt.append(f"\n  camino: {' → '.join(r.cadena)} → aquí")
            if r.evidencia and r.estado in ("publica", "autenticada"):
                txt.append(f"\n  {r.evidencia}", style="dim")
            parts.append(txt)
        if f.known_matches:
            txt = Text("\nPosiblemente ya conocido:", style="bold yellow")
            for m in f.known_matches:
                txt.append(f"\n  • {m.level}: {m.cve or m.advisory_id}")
                if m.affects_analyzed:
                    txt.append(" — afecta a la versión analizada", style="red")
                txt.append(f"\n    {'; '.join(m.reasons)}", style="dim")
                if m.url:
                    txt.append(f"\n    {m.url}", style="dim underline")
            parts.append(txt)
        elif self.scan.known_checked:
            parts.append(Text("\nSin antecedentes: no coincide con avisos publicados del proyecto.", style="green"))
        if f.triage_notes:
            parts.append(Text("\n" + "\n".join(f"• {n}" for n in f.triage_notes), style="dim"))
        if f.remediation:
            parts.append(Text(f"\nCómo corregirlo: {f.remediation}", style="italic"))
        ficha.update(Group(*parts))
        self.query_one("#detalle", VerticalScroll).scroll_home(animate=False)

    def code(self, f: Finding):
        """Código con contexto si el proyecto está en el disco; si no, solo las líneas del hallazgo."""
        s, e = f.location.start_line, max(f.location.end_line, f.location.start_line)
        if self.source_root:
            path = self.source_root / f.location.path
            try:
                lines = path.read_text(errors="replace").splitlines()
                a, b = max(1, s - CONTEXT), min(len(lines), e + CONTEXT)
                return Syntax("\n".join(lines[a - 1:b]), _lexer(f.location.path), line_numbers=True, start_line=a,
                              highlight_lines=set(range(s, e + 1)), word_wrap=True)
            except OSError:
                pass
        if f.location.snippet:
            return Syntax(f.location.snippet, _lexer(f.location.path), line_numbers=True, start_line=max(s, 1),
                          word_wrap=True)
        return Text("(sin código: el proyecto se analizó desde una URL y no se guardó una copia)", style="dim")

    # ------------------------------------------------------------------ acciones
    def _selected(self) -> Finding | None:
        fp = self.current_fp()
        return self.findings.get(fp) if fp else None

    def _set_state(self, f: Finding, st: str, case_id: str = "") -> None:
        self.states[f.fingerprint] = (st, case_id)
        self.touched.add(f.fingerprint)
        t = self.query_one(DataTable)
        try:
            t.update_cell(f.fingerprint, "estado", self.cells(f)[0])
        except Exception:
            pass
        self.refresh_bar()
        self.show_detail(f.fingerprint)

    def _next_pending(self) -> None:
        t = self.query_one(DataTable)
        rows = self.visible()
        start = t.cursor_row
        for i in list(range(start + 1, len(rows))) + list(range(0, start)):
            if self.states[rows[i].fingerprint][0] == "pendiente":
                t.move_cursor(row=i)
                return

    def action_confirmar(self) -> None:
        f = self._selected()
        if not f:
            return
        if self.states[f.fingerprint][0] != "pendiente":
            self.notify("Ese candidato ya está resuelto (u para deshacer).", severity="warning")
            return
        case = triage_ops.confirm(self.store, self.cfg, self.scan, f)
        self.undo.append(("confirmar", f.fingerprint, case.id))
        self._set_state(f, "confirmado", case.id)
        self.notify(f"Caso {case.id} creado. Después: hallazgo cvss {case.id}", title="Confirmado")
        self._next_pending()

    def action_descartar(self) -> None:
        f = self._selected()
        if not f:
            return
        if self.states[f.fingerprint][0] != "pendiente":
            self.notify("Ese candidato ya está resuelto (u para deshacer).", severity="warning")
            return

        def done(motivo: str | None) -> None:
            if motivo is None:
                return
            triage_ops.discard(self.store, f, motivo)
            self.undo.append(("descartar", f.fingerprint, ""))
            self._set_state(f, "descartado")
            self._next_pending()

        self.push_screen(TextoScreen(f"Descartar {f.rule_id} en {f.location.path}:{f.location.start_line}",
                                     "Motivo (opcional): falso positivo, código de pruebas, validado…"), done)

    def action_siguiente(self) -> None:
        self._next_pending()

    def action_deshacer(self) -> None:
        if not self.undo:
            self.notify("No hay nada que deshacer en esta sesión.")
            return
        kind, fp, case_id = self.undo.pop()
        f = self.findings[fp]
        if kind == "confirmar":
            self.store.delete_case(case_id)
            self.notify(f"Caso {case_id} eliminado.")
        else:
            self.store.undiscard(fp)
            self.notify("Descarte deshecho.")
        self._set_state(f, "pendiente")
        self.refresh_table(keep=fp)

    def action_buscar(self) -> None:
        def done(texto: str | None) -> None:
            if texto is not None:
                self.query_text = texto.strip()
                self.refresh_table()

        self.push_screen(TextoScreen("Buscar", "Texto en la regla, el título, la ruta o el CWE (vacío: todos)",
                                     self.query_text), done)

    def action_baja(self) -> None:
        self.show_low = not self.show_low
        self.refresh_table()

    def action_iac(self) -> None:
        self.show_iac = not self.show_iac
        self.refresh_table()

    def action_resueltos(self) -> None:
        self.show_resolved = not self.show_resolved
        self.refresh_table()

    def action_orden(self) -> None:
        self.sort_idx = (self.sort_idx + 1) % len(SORTS)
        self.refresh_table()

    def action_editor(self) -> None:
        f = self._selected()
        if not f:
            return
        if not self.source_root:
            self.notify("El proyecto se analizó desde una URL: usa scan --keep CARPETA para tener el código en el "
                        "disco.", severity="warning")
            return
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or next(
            (e for e in ("nano", "vim", "vi") if shutil.which(e)), None)
        if not editor:
            self.notify("Define la variable EDITOR (por ejemplo, export EDITOR=nano).", severity="warning")
            return
        path = self.source_root / f.location.path
        with self.suspend():
            subprocess.run([*shlex.split(editor), f"+{f.location.start_line}", str(path)])
        self.show_detail(f.fingerprint)


def run(store: Store, cfg: Config, scan: ScanResult, todos: bool = False) -> None:
    TriageApp(store, cfg, scan, todos).run()
