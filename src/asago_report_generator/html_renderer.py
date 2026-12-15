"""Offline single-file HTML renderer for the ASAGO run report.

``render_html(model)`` turns an ``asago-report-model-v1`` dict into one
self-contained HTML document holding four switchable views:

* Brief: findings first, for a short read.
* Analysis: policy risk funnel, STPA model and the full risk disposition ledger.
* Workbench: master-detail inspector that traces every scenario and ledger item.
* Audit: print-ready risk matrix, disposition table and evidence appendix.

The Python view builders in ``views/`` decide what to show. The presentation
lives in four replaceable templates under ``templates/``: ``tokens.css``
(theme tokens), ``report.css`` (layout and print styles), ``report.js``
(view switching, workbench filters, disclosures) and ``page.html`` (the
document shell with ``{{SLOT}}`` markers). ``template_dir`` may override any
of them; files it does not hold fall back to the bundled defaults. Every
template is inlined, so the output stays one offline file.

Every piece of model text is escaped with ``html.escape``. The inline script
only switches views, filters the workbench list and toggles panes; it never
inserts model text as HTML. A strict Content-Security-Policy
(``default-src 'none'`` plus a hash for the one inline script) blocks every
network request, so the file behaves the same under ``file://`` and offline.
Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from importlib import resources
from pathlib import Path

from .compact import expand_model
from .html_helpers import VIEWS, _e
from .views import ReportContext, view_analysis, view_audit, view_brief, view_workbench

TEMPLATE_FILES = ("tokens.css", "report.css", "report.js", "page.html")
PAGE_SLOTS = frozenset(
    {
        "TITLE",
        "CSP",
        "DEFAULT_VIEW",
        "TOKENS_CSS",
        "REPORT_CSS",
        "VIEW_BRIEF",
        "VIEW_ANALYSIS",
        "VIEW_WORKBENCH",
        "VIEW_AUDIT",
        "SWITCHER",
        "MODEL_JSON",
        "REPORT_JS",
    }
)
_SLOT = re.compile(r"\{\{([A-Z][A-Z0-9_]*)\}\}")
_URL = re.compile(r"https?://", re.IGNORECASE)
# The CSP hash covers exactly the text between these tags, so the slot must fill the element.
_SCRIPT_ELEMENT = "<script>{{REPORT_JS}}</script>"


class TemplateError(ValueError):
    """A presentation template directory or file that cannot be used."""


def load_templates(template_dir: str | Path | None = None) -> dict[str, str]:
    """Return the four templates by file name, preferring files found in ``template_dir``."""
    override = None
    if template_dir is not None:
        override = Path(template_dir)
        if not override.is_dir():
            raise TemplateError(f"template directory not found: {template_dir}")
    bundled = resources.files(__package__).joinpath("templates")
    out = {}
    for name in TEMPLATE_FILES:
        custom = override / name if override is not None else None
        try:
            if custom is not None and custom.is_file():
                text = custom.read_text(encoding="utf-8")
            else:
                text = bundled.joinpath(name).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise TemplateError(f"cannot read template {name}: {exc}") from exc
        if _URL.search(text):
            raise TemplateError(f"{name} contains an http(s) URL; the report must stay offline")
        out[name] = text
    _check(out)
    return out


def _check(t: dict[str, str]) -> None:
    for name, closer in (
        ("tokens.css", "</style"),
        ("report.css", "</style"),
        ("report.js", "</script"),
    ):
        if closer in t[name].lower():
            raise TemplateError(f"{name} must not contain {closer}>")
    page = t["page.html"]
    unknown = sorted(set(_SLOT.findall(page)) - PAGE_SLOTS)
    if unknown:
        raise TemplateError(
            "page.html has unknown slots: " + ", ".join(f"{{{{{s}}}}}" for s in unknown)
        )
    if "{{CSP}}" not in page:
        raise TemplateError("page.html must keep the {{CSP}} slot; it keeps the report offline")
    if "{{REPORT_JS}}" in page and _SCRIPT_ELEMENT not in page:
        raise TemplateError(f"page.html must place the script as {_SCRIPT_ELEMENT}")


def _switcher() -> str:
    first = VIEWS[0][0]
    buttons = "".join(
        f'<button type="button" class="sw-btn" data-view-btn="{key}" '
        f'aria-pressed="{"true" if key == first else "false"}" '
        f'title="{_e(label)}: {_e(desc)}">{_e(label)}</button>'
        for key, label, desc in VIEWS
    )
    return (
        f'<nav class="switcher" aria-label="Report view">'
        f'<button type="button" class="sw-btn sw-arrow" data-view-step="-1" title="Previous view (\u2190)" '
        f'aria-label="Previous view">\u2190</button>{buttons}'
        f'<button type="button" class="sw-btn sw-arrow" data-view-step="1" title="Next view (\u2192)" '
        f'aria-label="Next view">\u2192</button></nav>'
    )


def _embed_json(model: dict) -> str:
    text = json.dumps(model, ensure_ascii=False, separators=(",", ":"))
    # Keep model text from closing the script element or opening an HTML comment.
    return (
        text.replace("</", "<\\/")
        .replace("<!--", "<\\u0021--")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html(model: dict, template_dir: str | Path | None = None) -> str:
    """Render ``model`` into one offline HTML document using the bundled or overridden templates."""
    t = load_templates(template_dir)
    c = ReportContext(expand_model(model))
    js = t["report.js"]
    script_hash = base64.b64encode(hashlib.sha256(js.encode("utf-8")).digest()).decode("ascii")
    csp = (
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
        f"script-src 'sha256-{script_hash}'; base-uri 'none'; form-action 'none'"
    )
    title = " \u00b7 ".join(x for x in ("ASAGO run report", c.target, c.run_id) if x)
    slots = {
        "TITLE": _e(title),
        "CSP": _e(csp),
        "DEFAULT_VIEW": VIEWS[0][0],
        "TOKENS_CSS": t["tokens.css"],
        "REPORT_CSS": t["report.css"],
        "VIEW_BRIEF": view_brief(c),
        "VIEW_ANALYSIS": view_analysis(c),
        "VIEW_WORKBENCH": view_workbench(c),
        "VIEW_AUDIT": view_audit(c),
        "SWITCHER": _switcher(),
        "MODEL_JSON": _embed_json(model),
        "REPORT_JS": js,
    }
    # One pass: slot-like text inside model content or other slot values is never expanded.
    return _SLOT.sub(lambda m: slots[m.group(1)], t["page.html"])


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 4):
        print(
            "usage: html_renderer.py <report-model.json> <out.html> [template-dir]", file=sys.stderr
        )
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        model = json.load(fh)
    text = render_html(model, argv[3] if len(argv) == 4 else None)
    with open(argv[2], "w", encoding="utf-8") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
