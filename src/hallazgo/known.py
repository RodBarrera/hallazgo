"""Vulnerabilidades ya publicadas del propio proyecto y cruce con los hallazgos.

Fuentes:
  - GitHub Security Advisories del repositorio (GHSA publicados por los mantenedores)
  - OSV.dev por commit: avisos que afectan exactamente al commit analizado
  - OSV.dev por paquete: historial de avisos del paquete que publica el proyecto (PyPI, npm, Packagist)
  - NVD (CVE): búsqueda por nombre, filtrada a CVE que enlazan al repositorio

El cruce es heurístico: un CVE rara vez indica archivo y línea. Se usan los commits de
corrección (qué archivos cambiaron), las menciones de archivos en el texto y el CWE.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import tomllib
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath

import httpx

from .models import Finding, KnownAdvisory, KnownMatch

GITHUB_API = "https://api.github.com"
OSV_QUERY = "https://api.osv.dev/v1/query"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = timedelta(hours=24)
MAX_COMMITS = 80

REPO_RX = re.compile(r"(?:https?://|ssh://git@|git@)(github\.com|gitlab\.com|codeberg\.org)[/:]([^/\s]+)/([^/\s#?]+)")
COMMIT_RX = re.compile(
    r"https?://(github\.com|gitlab\.com|codeberg\.org)/([^/\s]+)/([^/\s]+?)/(?:-/)?(?:commit|commits|pull/\d+/commits)/([0-9a-f]{7,40})",
    re.I)
SHA_RX = re.compile(r"^[0-9a-f]{40}$")
GHSA_RX = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}", re.I)
CVE_RX = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
# Mensajes que mencionan un aviso sin corregirlo ("no aplica", reversiones, notas de versión)
NOT_A_FIX_RX = re.compile(r"not applicable|not affected|unaffected|false positive|\brevert", re.I)
MAX_IDS_PER_COMMIT = 3        # más IDs en un mensaje = nota de versión, no una corrección puntual
MAX_FILES_PER_FIX = 200       # una "corrección" que toca más archivos es una integración de rama
HISTORY_TTL = timedelta(hours=24)
GLOBAL_TTL = timedelta(days=7)


def norm_id(value: str) -> str:
    v = value.strip()
    if v.upper().startswith("GHSA-"):
        return "GHSA-" + v[5:].lower()
    return v.upper()

# Familias de CWE que describen la misma falla con distinto nivel de detalle
CWE_FAMILIES = [
    {"CWE-89", "CWE-564", "CWE-943"},                       # SQL / consultas
    {"CWE-79", "CWE-80", "CWE-83", "CWE-87"},               # XSS
    {"CWE-78", "CWE-77", "CWE-88"},                         # comandos
    {"CWE-94", "CWE-95", "CWE-96", "CWE-1336"},             # código / plantillas
    {"CWE-22", "CWE-23", "CWE-35", "CWE-73", "CWE-98"},     # rutas e inclusión
    {"CWE-502", "CWE-915"},                                 # deserialización
    {"CWE-918"},                                            # SSRF
    {"CWE-601"},                                            # redirección
    {"CWE-798", "CWE-259", "CWE-321", "CWE-522"},           # credenciales
]
GENERIC_PARTS = {"src", "lib", "app", "apps", "addons", "controllers", "controller", "models", "model", "static",
                 "views", "view", "tests", "test", "public", "index.php", "main.py", "__init__.py", "utils",
                 "core", "api", "routes", "server.js", "index.js", "app.py", "includes", "inc", "modules"}


@dataclass(frozen=True)
class RepoRef:
    host: str
    owner: str
    name: str

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def url(self) -> str:
        return f"https://{self.host}/{self.slug}"


def parse_repo(url: str) -> RepoRef | None:
    m = REPO_RX.search(url or "")
    if not m:
        return None
    name = m.group(3)
    name = name[:-4] if name.endswith(".git") else name
    return RepoRef(m.group(1).lower(), m.group(2), name)


def _git(path: Path, *args: str, timeout: int = 120) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def _in_git(path: Path | None) -> bool:
    return path is not None and _git(path, "rev-parse", "--is-inside-work-tree") == "true"


def repo_from(source: str, path: Path | None) -> RepoRef | None:
    """Identifica el repositorio por la URL analizada o por el remoto 'origin' (también desde una subcarpeta)."""
    ref = parse_repo(source)
    if ref is None and _in_git(path):
        ref = parse_repo(_git(path, "remote", "get-url", "origin") or "")
    return ref


def repo_prefix(path: Path | None) -> str:
    """Ruta de la carpeta analizada dentro del repositorio, ej. 'addons/website_sale/' ('' si es la raíz)."""
    return (_git(path, "rev-parse", "--show-prefix") or "") if _in_git(path) else ""


def remote_head(repo: RepoRef) -> str | None:
    out = subprocess.run(["git", "ls-remote", repo.url, "HEAD"], capture_output=True, text=True, timeout=60)
    return out.stdout.split()[0] if out.returncode == 0 and out.stdout else None


def detect_packages(path: Path) -> list[tuple[str, str]]:
    """Paquetes que publica el proyecto analizado: (ecosistema OSV, nombre)."""
    pkgs: list[tuple[str, str]] = []
    try:
        if (path / "pyproject.toml").exists():
            name = tomllib.loads((path / "pyproject.toml").read_text()).get("project", {}).get("name")
            if name:
                pkgs.append(("PyPI", name))
        if not pkgs and (path / "setup.cfg").exists():
            m = re.search(r"^name\s*=\s*(\S+)", (path / "setup.cfg").read_text(), re.M)
            if m:
                pkgs.append(("PyPI", m.group(1)))
        if (path / "package.json").exists():
            data = json.loads((path / "package.json").read_text())
            if data.get("name") and not data.get("private"):
                pkgs.append(("npm", data["name"]))
        if (path / "composer.json").exists():
            data = json.loads((path / "composer.json").read_text())
            if data.get("name"):
                pkgs.append(("Packagist", data["name"]))
    except (ValueError, OSError, tomllib.TOMLDecodeError):
        pass
    return pkgs


def _commits_in(text: str, repo: RepoRef | None) -> list[str]:
    out = []
    for host, owner, name, sha in COMMIT_RX.findall(text or ""):
        if repo is None or (owner.lower() == repo.owner.lower() and name.lower().removesuffix(".git") == repo.name.lower()):
            out.append(sha.lower())
    return out


def _norm_cwe(values) -> list[str]:
    out = []
    for v in values or []:
        m = re.search(r"CWE-\d+", str(v), re.I)
        if m:
            out.append(m.group(0).upper())
    return sorted(set(out))


# ------------------------------------------------------------------ fuentes

class KnownSources:
    def __init__(self, cache_dir: Path, timeout: float = 30.0, refresh: bool = False):
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.refresh = refresh
        self.errors: list[str] = []
        headers = {"User-Agent": "hallazgo"}
        self.gh_headers = {**headers, "Accept": "application/vnd.github+json"}
        if os.environ.get("GITHUB_TOKEN"):
            self.gh_headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
        self.nvd_headers = dict(headers)
        if os.environ.get("NVD_API_KEY"):
            self.nvd_headers["apiKey"] = os.environ["NVD_API_KEY"]
        self.client = httpx.Client(timeout=timeout, follow_redirects=True)

    # --- caché ---
    def _cached(self, key: str, loader) -> list[KnownAdvisory]:
        path = self.cache_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", key) + ".json")
        if path.exists() and not self.refresh:
            data = json.loads(path.read_text())
            if datetime.now() - datetime.fromisoformat(data["when"]) < CACHE_TTL:
                return [KnownAdvisory.model_validate(a) for a in data["items"]]
        items = loader()
        path.write_text(json.dumps({"when": datetime.now().isoformat(),
                                    "items": [a.model_dump() for a in items]}, ensure_ascii=False))
        return items

    def _safe(self, name: str, fn) -> list[KnownAdvisory]:
        try:
            return fn()
        except Exception as e:  # una fuente caída no debe impedir el resto
            self.errors.append(f"{name}: {type(e).__name__}: {str(e)[:160]}")
            return []

    # --- GitHub ---
    def github(self, repo: RepoRef) -> list[KnownAdvisory]:
        if repo.host != "github.com":
            return []

        def load():
            items, url = [], f"{GITHUB_API}/repos/{repo.slug}/security-advisories?state=published&per_page=100"
            while url:
                r = self.client.get(url, headers=self.gh_headers)
                if r.status_code == 404:
                    return items
                r.raise_for_status()
                for a in r.json():
                    text = f"{a.get('summary', '')}\n{a.get('description', '')}"
                    cwes = a.get("cwe_ids") or [c.get("cwe_id") for c in a.get("cwes") or []]
                    items.append(KnownAdvisory(
                        id=a["ghsa_id"], aliases=[a["cve_id"]] if a.get("cve_id") else [], source="github",
                        summary=a.get("summary", ""), details=a.get("description") or "",
                        cwe=_norm_cwe(cwes), published=(a.get("published_at") or "")[:10],
                        url=a.get("html_url", ""), fix_commits=_commits_in(text, repo)))
                url = r.links.get("next", {}).get("url")
            return items

        return self._safe("github", lambda: self._cached(f"github_{repo.slug}", load))

    # --- OSV ---
    @staticmethod
    def _from_osv(v: dict, repo: RepoRef | None, affects: bool) -> KnownAdvisory:
        commits = []
        for ref in v.get("references", []):
            commits += _commits_in(ref.get("url", ""), repo)
        for aff in v.get("affected", []):
            for rng in aff.get("ranges", []):
                if rng.get("type") == "GIT" and (repo is None or parse_repo(rng.get("repo", "")) == repo):
                    commits += [e["fixed"].lower() for e in rng.get("events", []) if e.get("fixed")]
        cwes = (v.get("database_specific") or {}).get("cwe_ids") or []
        return KnownAdvisory(
            id=v["id"], aliases=v.get("aliases", []), source="osv", summary=v.get("summary", ""),
            details=v.get("details", ""), cwe=_norm_cwe(cwes), published=(v.get("published") or "")[:10],
            url=f"https://osv.dev/vulnerability/{v['id']}", fix_commits=sorted(set(commits)),
            affects_analyzed=affects)

    def _osv_query(self, body: dict) -> list[dict]:
        vulns, token = [], None
        while True:
            payload = {**body, **({"page_token": token} if token else {})}
            r = self.client.post(OSV_QUERY, json=payload)
            r.raise_for_status()
            data = r.json()
            vulns += data.get("vulns", [])
            token = data.get("next_page_token")
            if not token:
                return vulns

    def osv_commit(self, commit: str, repo: RepoRef | None) -> list[KnownAdvisory]:
        if not commit or not SHA_RX.match(commit):
            return []
        return self._safe("osv-commit", lambda: self._cached(
            f"osv_commit_{commit}",
            lambda: [self._from_osv(v, repo, True) for v in self._osv_query({"commit": commit})]))

    def osv_package(self, ecosystem: str, name: str, repo: RepoRef | None) -> list[KnownAdvisory]:
        return self._safe(f"osv-{ecosystem}", lambda: self._cached(
            f"osv_pkg_{ecosystem}_{name}",
            lambda: [self._from_osv(v, repo, False)
                     for v in self._osv_query({"package": {"ecosystem": ecosystem, "name": name}})]))

    # --- NVD ---
    def nvd(self, repo: RepoRef) -> list[KnownAdvisory]:
        needle = f"{repo.host}/{repo.slug}".lower()

        def load():
            items, start, total = [], 0, 1
            while start < total:
                r = self.client.get(NVD_API, headers=self.nvd_headers,
                                    params={"keywordSearch": repo.name, "resultsPerPage": 2000, "startIndex": start})
                r.raise_for_status()
                data = r.json()
                total = data.get("totalResults", 0)
                for item in data.get("vulnerabilities", []):
                    cve = item["cve"]
                    refs = [x.get("url", "") for x in cve.get("references", [])]
                    if not any(needle in u.lower() for u in refs):
                        continue  # solo CVE que enlazan al repositorio analizado
                    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                    cwes = [d.get("value") for w in cve.get("weaknesses", []) for d in w.get("description", [])]
                    commits = [c for u in refs for c in _commits_in(u, repo)]
                    items.append(KnownAdvisory(
                        id=cve["id"], source="nvd", summary=desc[:200], details=desc, cwe=_norm_cwe(cwes),
                        published=(cve.get("published") or "")[:10],
                        url=f"https://nvd.nist.gov/vuln/detail/{cve['id']}", fix_commits=sorted(set(commits))))
                start += data.get("resultsPerPage", 2000) or 2000
                if start < total:
                    time.sleep(0.7 if "apiKey" in self.nvd_headers else 6.5)  # límite de la API sin llave
            return items

        return self._safe("nvd", lambda: self._cached(f"nvd_{repo.host}_{repo.slug}", load))

    # --- base global de GitHub: referencias (commits) y CWE de cada GHSA ---
    @property
    def has_github_token(self) -> bool:
        return "Authorization" in self.gh_headers

    def github_global(self, ghsa_id: str) -> dict | None:
        path = self.cache_dir / f"ghsa_{ghsa_id}.json"
        if path.exists() and not self.refresh:
            data = json.loads(path.read_text())
            if datetime.now() - datetime.fromisoformat(data["when"]) < GLOBAL_TTL:
                return data["item"]
        r = self.client.get(f"{GITHUB_API}/advisories/{ghsa_id}", headers=self.gh_headers)
        if r.status_code == 404:
            item = None
        else:
            r.raise_for_status()
            a = r.json()
            item = {"references": a.get("references") or [], "cve_id": a.get("cve_id"),
                    "cwes": [c.get("cwe_id") for c in a.get("cwes") or []]}
        path.write_text(json.dumps({"when": datetime.now().isoformat(), "item": item}))
        return item

    # --- archivos que cambió cada corrección ---
    def commit_files(self, sha: str, path: Path | None, repo: RepoRef | None) -> list[str]:
        if _in_git(path) and SHA_RX.match(sha):
            if _git(path, "cat-file", "-e", f"{sha}^{{commit}}") is None:
                _git(path, "fetch", "--quiet", "--depth", "2", "origin", sha, timeout=180)
            files = _git(path, "diff-tree", "--no-commit-id", "--name-only", "-r", f"{sha}^", sha)
            if files is None:
                files = _git(path, "show", "--name-only", "--format=", sha)
            if files:
                return [f for f in files.splitlines() if f.strip()]
        if repo is not None and repo.host == "github.com":
            try:
                r = self.client.get(f"{GITHUB_API}/repos/{repo.slug}/commits/{sha}", headers=self.gh_headers)
                if r.status_code == 200:
                    return [f["filename"] for f in r.json().get("files", [])]
            except httpx.HTTPError:
                pass
        return []

    def close(self) -> None:
        self.client.close()


class History:
    """Clon parcial del repositorio (commits y árboles, sin contenido de archivos) en caché.

    Sirve para encontrar los commits que mencionan un GHSA o CVE en su mensaje y para listar
    los archivos que cambió cada corrección sin descargar el código.
    """

    def __init__(self, repo: RepoRef, cache_dir: Path, refresh: bool = False):
        self.repo = repo
        self.path = cache_dir / "git" / f"{repo.host}_{repo.owner}_{repo.name}.git"
        self.refresh = refresh
        self.error: str | None = None

    def ensure(self) -> bool:
        marker = self.path / "hallazgo-actualizado"
        try:
            if not (self.path / "HEAD").exists():
                self.path.parent.mkdir(parents=True, exist_ok=True)
                out = subprocess.run(["git", "clone", "--quiet", "--bare", "--filter=blob:none", self.repo.url,
                                      str(self.path)], capture_output=True, text=True, timeout=1800)
                if out.returncode != 0:
                    self.error = out.stderr.strip()[:200]
                    return False
                marker.write_text(datetime.now().isoformat())
            elif self.refresh or not marker.exists() or \
                    datetime.now() - datetime.fromisoformat(marker.read_text()) > HISTORY_TTL:
                _git(self.path, "fetch", "--quiet", "--filter=blob:none", "origin", "+refs/heads/*:refs/heads/*",
                     timeout=1800)
                marker.write_text(datetime.now().isoformat())
            return True
        except (OSError, subprocess.TimeoutExpired, ValueError) as e:
            self.error = str(e)[:200]
            return False

    def index(self) -> dict[str, list[str]]:
        """ID (GHSA/CVE normalizado) → commits cuyo mensaje lo menciona como corrección."""
        out = _git(self.path, "log", "--all", "--format=%H%x1f%B%x1e", timeout=600) or ""
        idx: dict[str, list[str]] = {}
        for entry in out.split("\x1e"):
            if "\x1f" not in entry:
                continue
            sha, _, msg = entry.lstrip("\r\n").partition("\x1f")
            sha = sha.strip()
            if not SHA_RX.match(sha):
                continue
            ids = {norm_id(x) for x in GHSA_RX.findall(msg) + CVE_RX.findall(msg)}
            if not ids or len(ids) > MAX_IDS_PER_COMMIT or NOT_A_FIX_RX.search(msg):
                continue
            for i in ids:
                idx.setdefault(i, []).append(sha)
        return idx

    def files(self, sha: str) -> list[str] | None:
        out = _git(self.path, "diff-tree", "--no-commit-id", "--name-only", "-r", f"{sha}^", sha, timeout=180)
        if out is None:
            out = _git(self.path, "show", "--name-only", "--format=", sha, timeout=180)
        if out is None:
            return None
        files = [f for f in out.splitlines() if f.strip()]
        return files if len(files) <= MAX_FILES_PER_FIX else []


def merge(advisories: list[KnownAdvisory]) -> list[KnownAdvisory]:
    """Une avisos repetidos entre fuentes (GHSA ↔ CVE ↔ PYSEC) en un solo registro."""
    merged: list[KnownAdvisory] = []
    index: dict[str, KnownAdvisory] = {}
    for a in advisories:
        keys = {a.id, *a.aliases}
        target = next((index[k] for k in keys if k in index), None)
        if target is None:
            target = a.model_copy(deep=True)
            merged.append(target)
        else:
            target.aliases = sorted(set(target.aliases) | keys - {target.id})
            target.cwe = sorted(set(target.cwe) | set(a.cwe))
            target.fix_commits = sorted(set(target.fix_commits) | set(a.fix_commits))
            target.fix_evidence = sorted(set(target.fix_evidence) | set(a.fix_evidence))
            target.affects_analyzed = target.affects_analyzed or a.affects_analyzed
            target.summary = target.summary or a.summary
            target.details = target.details if len(target.details) >= len(a.details) else a.details
            target.published = target.published or a.published
        for k in {target.id, *target.aliases}:
            index[k] = target
    return merged


def collect(repo: RepoRef | None, path: Path | None, commit: str | None, cache_dir: Path,
            refresh: bool = False, with_files: bool = True,
            history: bool = True) -> tuple[list[KnownAdvisory], list[str], list[str]]:
    """Devuelve (avisos, errores, notas)."""
    src = KnownSources(cache_dir, refresh=refresh)
    notes: list[str] = []
    try:
        found: list[KnownAdvisory] = []
        if repo:
            found += src.github(repo)
            found += src.nvd(repo)
        if commit:
            found += src.osv_commit(commit, repo)
        if path is not None:
            for eco, name in detect_packages(path):
                found += src.osv_package(eco, name, repo)
        advisories = merge(found)
        for a in advisories:
            if a.fix_commits and not a.fix_evidence:
                a.fix_evidence = ["aviso"]

        # 1) Base global de GitHub: referencias y CWE de los GHSA incompletos (requiere token)
        incomplete = [a for a in advisories if a.id.startswith("GHSA-") and (not a.fix_commits or not a.cwe)]
        if incomplete and src.has_github_token:
            for a in incomplete:
                try:
                    g = src.github_global(a.id)
                except Exception as e:
                    src.errors.append(f"github-global: {type(e).__name__}: {str(e)[:120]}")
                    break
                if not g:
                    continue
                shas = [s for ref in g["references"] for s in _commits_in(str(ref), repo)]
                if shas:
                    a.fix_commits = sorted(set(a.fix_commits) | set(shas))
                    a.fix_evidence = sorted(set(a.fix_evidence) | {"aviso"})
                a.cwe = a.cwe or _norm_cwe(g["cwes"])
                if g.get("cve_id") and g["cve_id"] not in a.aliases:
                    a.aliases.append(g["cve_id"])
        elif incomplete:
            notes.append(f"{len(incomplete)} avisos de GitHub vienen sin commit o sin CWE. Con GITHUB_TOKEN "
                         "configurado, Hallazgo los completa con la base global de GitHub.")

        # 2) Historial de git: commits cuyo mensaje menciona el GHSA o CVE
        hist = None
        if repo and history and advisories:
            hist = History(repo, cache_dir, refresh)
            if hist.ensure():
                idx = hist.index()
                added = 0
                for a in advisories:
                    shas = {s for key in {a.id, *a.aliases} for s in idx.get(norm_id(key), [])}
                    if shas - set(a.fix_commits):
                        added += not a.fix_commits
                        a.fix_commits = sorted(set(a.fix_commits) | shas)
                        a.fix_evidence = sorted(set(a.fix_evidence) | {"historial"})
                if added:
                    notes.append(f"El historial de git aportó el commit de corrección de {added} avisos.")
            else:
                src.errors.append(f"historial: no se pudo descargar ({hist.error})")
                hist = None

        # 3) Archivos que cambió cada corrección
        if with_files:
            shas = list(dict.fromkeys(s for a in advisories for s in a.fix_commits))
            files_by_sha: dict[str, list[str]] = {}
            for s in shas[: (2000 if hist else MAX_COMMITS)]:
                files = hist.files(s) if hist else None
                files_by_sha[s] = files if files is not None else src.commit_files(s, path, repo)
            for a in advisories:
                a.fixed_files = sorted({f for s in a.fix_commits for f in files_by_sha.get(s, [])})
        return advisories, src.errors, notes
    finally:
        src.close()


# ------------------------------------------------------------------ cruce

def _related(a: list[str], b: list[str]) -> set[str]:
    out = set(a) & set(b)
    for fam in CWE_FAMILIES:
        if fam & set(a) and fam & set(b):
            out |= fam & (set(a) | set(b))
    return out


def match(findings: list[Finding], advisories: list[KnownAdvisory], max_per_finding: int = 3,
          prefix: str = "") -> None:
    """Agrega a cada hallazgo las coincidencias con avisos publicados (probable o posible).

    prefix: ruta de la carpeta analizada dentro del repositorio, para comparar rutas completas.
    """
    for f in findings:
        f.known_matches = []
        if f.known_vulnerability or not f.location.path:
            continue
        path = PurePosixPath(prefix + f.location.path).as_posix()
        base = PurePosixPath(path).name.lower()
        parts = [p.lower() for p in PurePosixPath(path).parts[:-1] if len(p) >= 5 and p.lower() not in GENERIC_PARTS]
        found: list[KnownMatch] = []
        for a in advisories:
            text = f"{a.summary}\n{a.details}".lower()
            if prefix:
                fixed_same = path in a.fixed_files
            else:
                fixed_same = any(path == x or path.endswith("/" + x) or x.endswith("/" + path) for x in a.fixed_files)
            named = base not in GENERIC_PARTS and len(base) > 4 and base in text
            comp = next((p for p in parts if re.search(rf"\b{re.escape(p)}\b", text)), None)
            cwe = _related(f.cwe, a.cwe)
            reasons = []
            if fixed_same:
                reasons.append("la corrección de este aviso modificó este mismo archivo")
            if named:
                reasons.append(f"el aviso menciona el archivo {base}")
            if comp and not named:
                reasons.append(f"el aviso menciona «{comp}»")
            if cwe:
                reasons.append("mismo tipo de falla (" + ", ".join(sorted(cwe)) + ")")
            if (fixed_same or named) and cwe:
                level = "probable"
            elif fixed_same or named or (comp and cwe):
                level = "posible"
            else:
                continue
            found.append(KnownMatch(advisory_id=a.id, cve=a.cve, level=level, reasons=reasons, url=a.url,
                                    affects_analyzed=a.affects_analyzed))
        found.sort(key=lambda m: (m.level != "probable", not m.affects_analyzed, -len(m.reasons)))
        f.known_matches = found[:max_per_finding]
