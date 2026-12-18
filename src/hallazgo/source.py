"""Obtiene el código a analizar: una carpeta local o una URL de git (clon temporal)."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .models import ProjectInfo

GIT_URL = re.compile(r"^(https?://|git@|ssh://)")


def is_url(target: str) -> bool:
    return bool(GIT_URL.match(target))


def _git(args: list[str], cwd: Path | None = None) -> str:
    out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=600)
    if out.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} falló: {out.stderr.strip()}")
    return out.stdout.strip()


def _commit_of(path: Path) -> str | None:
    try:
        return _git(["rev-parse", "HEAD"], cwd=path)
    except Exception:
        return None


def _name_from_url(url: str) -> str:
    name = url.rstrip("/").split("/")[-1]
    return name[:-4] if name.endswith(".git") else name


@contextmanager
def checkout(target: str, ref: str | None = None, keep: Path | None = None) -> Iterator[tuple[Path, ProjectInfo]]:
    """Entrega (ruta_local, ProjectInfo). Si target es URL, clona y luego borra (salvo --keep)."""
    if not is_url(target):
        path = Path(target).expanduser().resolve()
        if not path.is_dir():
            raise FileNotFoundError(f"No existe la carpeta {path}")
        yield path, ProjectInfo(name=path.name, source=str(path), ref=ref, commit=_commit_of(path))
        return

    if shutil.which("git") is None:
        raise RuntimeError("git no está instalado (sudo apt install git)")

    tmp = Path(tempfile.mkdtemp(prefix="hallazgo-"))
    dest = keep.expanduser().resolve() if keep else tmp / _name_from_url(target)
    try:
        if ref:
            # Clon parcial (sin blobs) para poder hacer checkout de cualquier tag/commit
            _git(["clone", "--filter=blob:none", "--no-checkout", target, str(dest)])
            _git(["checkout", "--quiet", ref], cwd=dest)
        else:
            _git(["clone", "--depth", "1", target, str(dest)])
        info = ProjectInfo(name=_name_from_url(target), source=target, ref=ref, commit=_commit_of(dest))
        yield dest, info
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
