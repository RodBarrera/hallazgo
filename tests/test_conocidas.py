"""Tests del cruce con vulnerabilidades ya publicadas (hallazgo.known)."""

import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from hallazgo import known
from hallazgo.models import Finding, KnownAdvisory, Location


def finding(path: str, cwe: list[str]) -> Finding:
    f = Finding(detector="semgrep", rule_id="r", title="t", cwe=cwe,
                location=Location(path=path, start_line=10, end_line=10))
    f.compute_fingerprint()
    return f


# ---------------------------------------------------------------- identificación del repo

def test_parse_repo_variantes():
    for url in ["https://github.com/odoo/odoo", "https://github.com/odoo/odoo.git",
                "git@github.com:odoo/odoo.git", "https://github.com/odoo/odoo/tree/20.0"]:
        r = known.parse_repo(url)
        assert (r.host, r.owner, r.name) == ("github.com", "odoo", "odoo"), url
    assert known.parse_repo("/home/kali/proyecto") is None


def test_commits_solo_del_mismo_repo():
    repo = known.parse_repo("https://github.com/acme/app")
    text = ("Fix: https://github.com/acme/app/commit/" + "a" * 40 +
            " y otro https://github.com/otro/lib/commit/" + "b" * 40 +
            " y https://github.com/acme/app/pull/12/commits/" + "c" * 40)
    assert known._commits_in(text, repo) == ["a" * 40, "c" * 40]


# ---------------------------------------------------------------- lectura de cada fuente

def test_osv_lee_rangos_git_y_referencias():
    repo = known.parse_repo("https://github.com/acme/app")
    v = {
        "id": "PYSEC-2025-1", "aliases": ["CVE-2025-1111", "GHSA-xxxx-yyyy-zzzz"],
        "summary": "SQL injection in report controller",
        "database_specific": {"cwe_ids": ["CWE-89"]},
        "published": "2025-03-01T00:00:00Z",
        "references": [{"type": "FIX", "url": "https://github.com/acme/app/commit/" + "d" * 40}],
        "affected": [{"ranges": [{"type": "GIT", "repo": "https://github.com/acme/app",
                                  "events": [{"introduced": "0"}, {"fixed": "E" * 40}]}]}],
    }
    a = known.KnownSources._from_osv(v, repo, affects=False)
    assert a.cve == "CVE-2025-1111"
    assert a.cwe == ["CWE-89"]
    assert set(a.fix_commits) == {"d" * 40, "e" * 40}


def _sources_with(handler, tmp_path) -> known.KnownSources:
    src = known.KnownSources(tmp_path / "cache")
    src.client = httpx.Client(transport=httpx.MockTransport(handler))
    return src


def test_github_advisories(tmp_path):
    def handler(req: httpx.Request):
        assert req.url.path == "/repos/acme/app/security-advisories"
        return httpx.Response(200, json=[{
            "ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-2222",
            "summary": "Stored XSS in comments.php",
            "description": "Patched in https://github.com/acme/app/commit/" + "f" * 40,
            "cwes": [{"cwe_id": "CWE-79", "name": "XSS"}],
            "html_url": "https://github.com/acme/app/security/advisories/GHSA-aaaa-bbbb-cccc",
            "published_at": "2026-02-01T10:00:00Z"}])
    src = _sources_with(handler, tmp_path)
    [a] = src.github(known.parse_repo("https://github.com/acme/app"))
    assert (a.id, a.cve, a.cwe, a.fix_commits) == ("GHSA-aaaa-bbbb-cccc", "CVE-2026-2222", ["CWE-79"], ["f" * 40])
    # la segunda consulta sale de la caché
    src.client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    assert len(src.github(known.parse_repo("https://github.com/acme/app"))) == 1


def test_nvd_filtra_por_repositorio(tmp_path):
    def cve(cid, url):
        return {"cve": {"id": cid, "published": "2024-05-05T00:00:00",
                        "descriptions": [{"lang": "en", "value": f"Issue {cid}"}],
                        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
                        "references": [{"url": url}]}}

    def handler(req):
        return httpx.Response(200, json={"totalResults": 2, "resultsPerPage": 2000, "vulnerabilities": [
            cve("CVE-2024-1", "https://github.com/acme/app/commit/" + "1" * 40),
            cve("CVE-2024-2", "https://github.com/otra/app/commit/" + "2" * 40)]})
    src = _sources_with(handler, tmp_path)
    res = src.nvd(known.parse_repo("https://github.com/acme/app"))
    assert [a.id for a in res] == ["CVE-2024-1"]
    assert res[0].fix_commits == ["1" * 40]


def test_fuente_caida_no_rompe(tmp_path):
    src = _sources_with(lambda r: httpx.Response(503), tmp_path)
    assert src.github(known.parse_repo("https://github.com/acme/app")) == []
    assert src.errors and src.errors[0].startswith("github")


def test_merge_une_ghsa_y_cve():
    a = KnownAdvisory(id="GHSA-1", aliases=["CVE-1"], source="github", cwe=["CWE-89"])
    b = KnownAdvisory(id="CVE-1", source="nvd", cwe=["CWE-564"], fix_commits=["a" * 40])
    c = KnownAdvisory(id="PYSEC-1", aliases=["CVE-1"], source="osv", affects_analyzed=True)
    [m] = known.merge([a, b, c])
    assert set(m.cwe) == {"CWE-89", "CWE-564"} and m.fix_commits == ["a" * 40] and m.affects_analyzed


# ---------------------------------------------------------------- reglas del cruce

def test_cruce_niveles():
    fix_mismo_archivo = KnownAdvisory(id="CVE-A", source="nvd", cwe=["CWE-89"],
                                      fixed_files=["addons/sale/controllers/portal.py"])
    menciona_archivo = KnownAdvisory(id="CVE-B", source="nvd", details="XSS in portal.py when rendering")
    solo_cwe = KnownAdvisory(id="CVE-C", source="nvd", cwe=["CWE-89"], summary="SQLi somewhere else")
    familia = KnownAdvisory(id="CVE-D", source="nvd", cwe=["CWE-564"], fixed_files=["addons/sale/controllers/portal.py"])
    otro_archivo = KnownAdvisory(id="CVE-E", source="nvd", cwe=["CWE-89"], fixed_files=["addons/stock/models/x.py"])

    f = finding("addons/sale/controllers/portal.py", ["CWE-89"])
    known.match([f], [fix_mismo_archivo, menciona_archivo, solo_cwe, familia, otro_archivo])
    got = {m.advisory_id: m.level for m in f.known_matches}
    assert got == {"CVE-A": "probable", "CVE-D": "probable", "CVE-B": "posible"}


def test_sin_avisos_queda_sin_antecedentes():
    f = finding("app.py", ["CWE-78"])
    known.match([f], [])
    assert f.known_matches == []


def test_dependencias_no_se_cruzan():
    f = finding("requirements.txt", [])
    f.known_vulnerability = True
    known.match([f], [KnownAdvisory(id="X", source="osv", fixed_files=["requirements.txt"])])
    assert f.known_matches == []


# ---------------------------------------------------------------- git real (requiere red hacia GitHub)

DVWA_FIX = "010b0bd54abc7bdd69663d75a011689b4c79edd6"  # "fix(exec-high): reorder subtitutions…" (dic 2024)


@pytest.mark.skipif(shutil.which("git") is None, reason="git no instalado")
def test_archivos_de_commit_real_dvwa(tmp_path):
    dest = tmp_path / "dvwa"
    r = subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/digininja/DVWA", str(dest)],
                       capture_output=True, timeout=300)
    if r.returncode != 0:
        pytest.skip("sin acceso a GitHub")
    src = known.KnownSources(tmp_path / "cache")
    files = src.commit_files(DVWA_FIX, dest, known.parse_repo("https://github.com/digininja/DVWA"))
    assert "vulnerabilities/exec/source/high.php" in files

    f = finding("vulnerabilities/exec/source/high.php", ["CWE-78"])
    adv = KnownAdvisory(id="CVE-DEMO-0001", source="nvd", cwe=["CWE-77"], fix_commits=[DVWA_FIX], fixed_files=files)
    known.match([f], [adv])
    assert f.known_matches[0].level == "probable"


def test_subcarpeta_usa_ruta_completa():
    adv = KnownAdvisory(id="CVE-X", source="nvd", cwe=["CWE-89"],
                        fixed_files=["addons/sale/controllers/main.py"])
    mismo = finding("controllers/main.py", ["CWE-89"])
    known.match([mismo], [adv], prefix="addons/sale/")
    assert mismo.known_matches and mismo.known_matches[0].level == "probable"
    otro_modulo = finding("controllers/main.py", ["CWE-89"])
    known.match([otro_modulo], [adv], prefix="addons/website_sale/")
    assert otro_modulo.known_matches == []


def test_repo_desde_subcarpeta(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git no instalado")
    sub = tmp_path / "addons" / "modulo"
    sub.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "remote", "add", "origin", "https://github.com/odoo/odoo.git"], check=True)
    assert known.repo_from(str(sub), sub) == known.parse_repo("https://github.com/odoo/odoo")
    assert known.repo_prefix(sub) == "addons/modulo/"


# ---------------------------------------------------------------- v0.3: historial de git y base global

def _git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   check=True, capture_output=True)


@pytest.fixture
def repo_con_historial(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("git no instalado")
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q", "-b", "main")
    (origin / "a.php").write_text("<?php echo 1;")
    _git(origin, "add", "."); _git(origin, "commit", "-qm", "inicio")
    (origin / "ajax").mkdir()
    (origin / "ajax" / "map.php").write_text("<?php // corregido")
    _git(origin, "add", "."); _git(origin, "commit", "-qm", "Merge pull request from GHSA-gcj4-2cp3-6h5j")
    (origin / "b.php").write_text("<?php")
    _git(origin, "add", "."); _git(origin, "commit", "-qm", "`GHSA-fgmj-fm8m-jvvx` is not applicable in this project")
    (origin / "CHANGELOG.md").write_text("x")
    _git(origin, "add", "."); _git(origin, "commit", "-qm",
                                    "Release 1.2: GHSA-aaaa-bbbb-cccc GHSA-cccc-dddd-ffff GHSA-gggg-hhhh-jjjj CVE-2024-1111")
    (origin / "c.php").write_text("<?php")
    _git(origin, "add", "."); _git(origin, "commit", "-qm", "Fix SQL injection (cve-2023-4444)")
    return origin


def test_norm_id():
    assert known.norm_id("ghsa-GCJ4-2cp3-6H5J") == "GHSA-gcj4-2cp3-6h5j"
    assert known.norm_id("cve-2023-4444") == "CVE-2023-4444"


def test_historial_indexa_correcciones(repo_con_historial, tmp_path):
    h = known.History(known.RepoRef("github.com", "acme", "app"), tmp_path / "cache")
    h.repo = type("R", (), {"url": str(repo_con_historial), "host": "github.com", "owner": "acme", "name": "app"})()
    assert h.ensure()
    idx = h.index()
    assert "GHSA-gcj4-2cp3-6h5j" in idx and "CVE-2023-4444" in idx
    assert "GHSA-fgmj-fm8m-jvvx" not in idx          # "not applicable"
    assert "GHSA-aaaa-bbbb-cccc" not in idx          # nota de versión con muchos IDs
    assert h.files(idx["GHSA-gcj4-2cp3-6h5j"][0]) == ["ajax/map.php"]


def test_collect_completa_con_historial_y_api_global(repo_con_historial, tmp_path, monkeypatch):
    repo = known.RepoRef("github.com", "acme", "app")
    monkeypatch.setattr(known.RepoRef, "url", property(lambda self: str(repo_con_historial)))
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    monkeypatch.setattr(known.KnownSources, "github", lambda self, r: [
        KnownAdvisory(id="GHSA-gcj4-2cp3-6h5j", source="github", summary="SQLi en mapa"),
        KnownAdvisory(id="GHSA-zzzz-zzzz-zzzz", source="github", summary="otro")])
    monkeypatch.setattr(known.KnownSources, "nvd", lambda self, r: [])
    monkeypatch.setattr(known.KnownSources, "github_global", lambda self, g: {
        "references": [], "cve_id": "CVE-2024-9999", "cwes": ["CWE-89"]} if g.startswith("GHSA-gcj4") else None)
    advs, errs, notes = known.collect(repo, None, None, tmp_path / "cache")
    a = next(x for x in advs if x.id == "GHSA-gcj4-2cp3-6h5j")
    assert a.cwe == ["CWE-89"] and "CVE-2024-9999" in a.aliases
    assert a.fix_evidence == ["historial"] and a.fixed_files == ["ajax/map.php"]
    assert any("historial" in n for n in notes) and not errs

    f = finding("ajax/map.php", ["CWE-89"])
    known.match([f], advs)
    assert f.known_matches[0].level == "probable"


def test_sin_token_avisa_en_notas(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(known.KnownSources, "github", lambda self, r: [KnownAdvisory(id="GHSA-q", source="github")])
    monkeypatch.setattr(known.KnownSources, "nvd", lambda self, r: [])
    _, _, notes = known.collect(known.RepoRef("github.com", "a", "b"), None, None, tmp_path, history=False)
    assert any("GITHUB_TOKEN" in n for n in notes)
