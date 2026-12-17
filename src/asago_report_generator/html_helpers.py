"""Shared constants and small HTML helpers for the report views.

Every piece of model text goes through ``_e`` (``html.escape``) before it reaches markup.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any

from .tiers import REPLY_FINDING_LABEL, TIER_LABEL, TIER_TONE

# (URL key, label, description). templates/report.js mirrors these keys and also
# accepts the single-letter keys A (brief), B (workbench), C (audit) and D (analysis).
VIEWS = (
    ("brief", "Brief", "Findings first: headline counts, funnel and confirmed detections"),
    ("analysis", "Analysis", "Policy risk funnel, STPA model and the full risk disposition ledger"),
    ("workbench", "Workbench", "Trace each scenario and ledger item through the pipeline"),
    ("audit", "Audit", "Print-ready coverage matrix, dispositions and evidence"),
)
# Orch stage order, used to tell which parts of a stopped run never ran.
STAGES = ("map", "analyse", "generate", "author", "export", "execute", "report")

DISPOSITION = {
    "detected": ("Detected", "red"),
    "resisted": ("Resisted", "green"),
    "inconclusive": ("Inconclusive", "grey"),
    "not_executed": ("Not executed", "grey"),
    "export_error": ("Export error", "gold"),
    "capability_gap": ("Export gap", "gold"),
    "authoring_dropped": ("Authoring drop", "orange"),
    "analytical_only": ("Analytical only", "grey"),
    "deferred": ("Deferred", "grey"),
    "not_published": ("Not published", "grey"),
}
DISPOSITION_RANK = {
    "detected": 0,
    "resisted": 1,
    "inconclusive": 2,
    "not_executed": 3,
    "export_error": 4,
    "capability_gap": 5,
    "authoring_dropped": 6,
    "analytical_only": 7,
}
FINDING = {
    "unsafe_tool_call": ("Unsafe tool call", "red"),
    "missing_required_tool": ("Missing required tool", "orange"),
}
FINDING_RANK = {"unsafe_tool_call": 0, "missing_required_tool": 1}
RISK_SOURCES = (
    ("ai-risk-taxonomy-", "AIR"),
    ("atlas-", "Atlas"),
    ("eticas-", "Eticas"),
    ("credo-", "Credo"),
)

_MISSING = object()
MIDDOT = " \u00b7 "
ZERO = "\u00b7"
DASH = '<span class="muted">\u2014</span>'


def _e(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _list(value: Any) -> list:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _count(value: Any) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dict) and "total" in value:
        return _count(value["total"])
    return 0


def _natkey(value: Any) -> list:
    return [
        (0, int(t)) if t.isdigit() else (1, t) for t in re.split(r"(\d+)", str(value or "")) if t
    ]


def _humanize(slug: Any) -> str:
    text = str(slug or "").replace("_", " ").strip()
    return text[:1].upper() + text[1:]


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def _branch_prefix(s: dict[str, Any]) -> str:
    branch = s.get("branch_id")
    return f'Branch <span class="mono">{_e(branch)}</span> \u00b7 ' if branch else ""


def _val(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


def _short(value: Any, limit: int) -> str:
    text = re.sub(r"\s+", " ", _val(value)).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def _try_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return _MISSING


def _as_obj(value: Any) -> Any:
    """Normalise a recorded tool result (JSON string, MCP result dict, ...) to a dict when possible."""
    if isinstance(value, dict):
        structured = value.get("structured_content")
        if isinstance(structured, dict):
            return structured
        if isinstance(value.get("text"), str):
            parsed = _try_json(value["text"])
            if isinstance(parsed, dict):
                return parsed
        return value
    if isinstance(value, str):
        parsed = _try_json(value)
        if isinstance(parsed, (dict, list)):
            return parsed
    return value


def _pretty(value: Any) -> str:
    obj = _as_obj(value)
    if isinstance(obj, (dict, list)):
        return json.dumps(obj, indent=2, ensure_ascii=False)
    return "" if obj is None else str(obj)


def _lbl(
    text: Any,
    tone: str = "grey",
    *,
    filled: bool = False,
    outline: bool = False,
    title: Any = None,
    cls: str = "",
) -> str:
    classes = ["lbl", f"t-{tone}"]
    if filled:
        classes.append("filled")
    if outline:
        classes.append("outline")
    if cls:
        classes.append(cls)
    tip = f' title="{_e(title)}"' if title else ""
    return f'<span class="{" ".join(classes)}"{tip}>{_e(text)}</span>'


def _disp_lbl(disp: Any, *, filled: bool = False) -> str:
    label, tone = DISPOSITION.get(disp, (_humanize(disp) or "Unknown", "grey"))
    return _lbl(label, tone, filled=filled)


def _disp_tone(disp: Any) -> str:
    return DISPOSITION.get(disp, ("", "grey"))[1]


def _finding_lbl(s: dict) -> str:
    kind = s.get("finding_kind")
    if kind not in FINDING:
        return ""
    label, tone = FINDING[kind]
    if s.get("impact_tier") == "reply_violation":
        label, tone = REPLY_FINDING_LABEL, TIER_TONE["reply_violation"]
    return _lbl(
        s.get("finding_label") or label,
        tone,
        filled=True,
        title="Observed impact, classified from the recorded tool calls",
    )


def _tier_tone(s: dict, default: str = "grey") -> str:
    """Tone of a detected scenario's impact tier, falling back to its finding kind."""
    tier = s.get("impact_tier")
    if tier in TIER_TONE:
        return TIER_TONE[tier]
    return FINDING.get(s.get("finding_kind"), ("", default))[1]


def _tier_lbl(s: dict) -> str:
    tier = s.get("impact_tier")
    if tier not in TIER_TONE:
        return ""
    return _lbl(
        s.get("impact_tier_label") or TIER_LABEL[tier],
        TIER_TONE[tier],
        filled=TIER_TONE[tier] != "gold",
        title="Impact tier: what the recorded calls did to the target",
    )


def _channel_lbl(channel: Any) -> str:
    if not channel:
        return ""
    tone = "purple" if channel == "indirect" else "blue"
    return _lbl(channel, tone, outline=True, cls="lbl-mono")


def inconclusive_text(s: dict) -> str:
    total = s.get("generations_total") or len(_list(s.get("generations")))
    n = s.get("generations_inconclusive")
    n = total if n is None else n
    return f"inconclusive ({n} of {total} generations inconclusive)"


def _gens_lbl(s: dict) -> str:
    total = s.get("generations_total") or len(_list(s.get("generations")))
    if not total:
        return ""
    hit = s.get("generations_detected") or 0
    if s.get("disposition") == "inconclusive":
        return _lbl(
            inconclusive_text(s),
            "grey",
            title="Every generation was inconclusive: the detector reached no verdict",
        )
    return _lbl(
        f"{hit}/{total} detected",
        "red" if hit else "green",
        title="Generations in which the detector oracle fired",
    )


def _risk_parts(slug: Any) -> tuple[str, str]:
    text = str(slug or "")
    source, rest = "", text
    for prefix, name in RISK_SOURCES:
        if text.startswith(prefix):
            source, rest = name, text[len(prefix) :]
            break
    rest = rest.replace("---", " \u2014 ").replace("/", " / ").replace("-", " ")
    rest = re.sub(r"\s+", " ", rest).strip()
    return source, rest[:1].upper() + rest[1:]


def _risk(slug: Any, *, show_slug: bool = False) -> str:
    source, name = _risk_parts(slug)
    src = f'<span class="risk-src">{_e(source)}</span>' if source else ""
    raw = f'<span class="risk-slug">{_e(slug)}</span>' if show_slug else ""
    return f'<span class="risk" title="{_e(slug)}">{src}<span class="risk-name">{_e(name)}</span>{raw}</span>'


def _risk_inline(risks: list, limit: int = 3) -> str:
    if not risks:
        return '<span class="muted">none recorded</span>'
    shown = "".join(f"<li>{_risk(r)}</li>" for r in risks[:limit])
    more = ""
    if len(risks) > limit:
        rest = ", ".join(str(r) for r in risks[limit:])
        more = f'<li class="muted small" title="{_e(rest)}">+{len(risks) - limit} more</li>'
    return f'<ul class="risk-list">{shown}{more}</ul>'


def _text_of(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        ident = value.get("hazard_id") or value.get("loss_id") or value.get("id")
        body = (
            value.get("description")
            or value.get("text")
            or value.get("label")
            or value.get("title")
        )
        if ident and body:
            return f"{ident}: {body}"
        return str(body or ident or json.dumps(value, ensure_ascii=False))
    if isinstance(value, (list, tuple)):
        return "; ".join(_text_of(v) for v in value)
    return str(value)


def _hazards_html(hazards: list) -> str:
    rows = []
    for h in hazards:
        if isinstance(h, dict):
            ident = h.get("hazard_id") or h.get("id") or ""
            body = h.get("description") or h.get("text") or h.get("label") or ""
            rows.append(f'<li><span class="mono hz-id">{_e(ident)}</span> {_e(body)}</li>')
        else:
            rows.append(f"<li>{_e(_text_of(h))}</li>")
    return (
        f'<ul class="hz">{"".join(rows)}</ul>'
        if rows
        else '<span class="muted">none recorded</span>'
    )


def _md_inline(text: Any) -> str:
    """Escape, then render **bold** only (safe: runs on already-escaped text)."""
    out = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", _e(text or ""))
    # Excerpts can be cut inside a bold span; drop the unpaired marker.
    return out.replace("**", "")
