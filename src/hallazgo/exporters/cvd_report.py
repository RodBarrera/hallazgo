from __future__ import annotations

from datetime import date, timedelta

from jinja2 import Environment, PackageLoader, StrictUndefined

from .. import __estado__, __version__
from ..models import Case


def render(case: Case, lang: str = "es", credit: str = "") -> str:
    env = Environment(loader=PackageLoader("hallazgo", "templates"), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    tpl = env.get_template(f"report_{lang}.md.j2")
    when = case.disclosure_date or (date.today() + timedelta(days=case.disclosure_days))
    credit = credit or ", ".join(case.credits)
    return tpl.render(c=case, disclosure_date=when.isoformat(), credit=credit, version=f"{__version__} ({__estado__})")
