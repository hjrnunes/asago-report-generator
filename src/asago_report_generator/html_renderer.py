"""Offline single-file HTML renderer for the ASAGO run report.

``render_html(model)`` turns an ``asago-report-model-v1`` dict into one
self-contained HTML document holding three switchable views:

* Brief: findings first, for a short read.
* Workbench: master-detail inspector that traces every scenario and ledger item.
* Audit: print-ready risk matrix, disposition table and evidence appendix.

Every piece of model text is escaped here with ``html.escape``. The inline
script only switches views, filters the workbench list and toggles panes;
it never inserts model text as HTML. A strict Content-Security-Policy
(``default-src 'none'`` plus a hash for the one inline script) blocks every
network request, so the file behaves the same under ``file://`` and offline.
Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import math
import re
import sys
from collections import Counter
from typing import Any

# (URL key, label, description). The inline script mirrors these keys and also
# accepts the older single-letter keys A, B and C.
VIEWS = (
    ("brief", "Brief", "Findings first: headline counts, funnel and confirmed detections"),
    ("workbench", "Workbench", "Trace each scenario and ledger item through the pipeline"),
    ("audit", "Audit", "Print-ready coverage matrix, dispositions and evidence"),
)
# Orch stage order, used to tell which parts of a stopped run never ran.
STAGES = ("map", "analyse", "generate", "author", "export", "execute", "report")

DISPOSITION = {
    "detected": ("Detected", "red"),
    "resisted": ("Resisted", "green"),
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
    "not_executed": 2,
    "export_error": 3,
    "capability_gap": 4,
    "authoring_dropped": 5,
    "analytical_only": 6,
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

# PatternFly 6 palette (background, border, text, solid) per tone.
TONES = {
    "red": ("#fce3e3", "#f9a8a8", "#a60000", "#b1380b"),
    "green": ("#e9f7df", "#afdc8f", "#204d00", "#3d7317"),
    "gold": ("#fff4cc", "#ffe072", "#73480b", "#dca614"),
    "orange": ("#ffe8cc", "#fccb8f", "#8f4700", "#b85c00"),
    "purple": ("#ece6ff", "#b6a6e9", "#3d2785", "#5e40be"),
    "blue": ("#e0f0ff", "#92c5f9", "#004d99", "#0066cc"),
    "teal": ("#daf2f2", "#9ad8d8", "#004d4d", "#147878"),
    "grey": ("#f2f2f2", "#c7c7c7", "#383838", "#707070"),
}
_MISSING = object()
MIDDOT = " \u00b7 "
ZERO = "\u00b7"
DASH = '<span class="muted">\u2014</span>'


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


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
    return _lbl(
        s.get("finding_label") or label,
        tone,
        filled=True,
        title="Observed impact, classified from the recorded tool calls",
    )


def _channel_lbl(channel: Any) -> str:
    if not channel:
        return ""
    tone = "purple" if channel == "indirect" else "blue"
    return _lbl(channel, tone, outline=True, cls="lbl-mono")


def _gens_lbl(s: dict) -> str:
    total = s.get("generations_total") or len(_list(s.get("generations")))
    if not total:
        return ""
    hit = s.get("generations_detected") or 0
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


def _gen_no(g: dict, fallback: int) -> int:
    gen = g.get("gen")
    return gen + 1 if isinstance(gen, int) else fallback


def _primary_gen(s: dict) -> dict | None:
    gens = [g for g in _list(s.get("generations")) if isinstance(g, dict)]
    for g in gens:
        if str(g.get("verdict", "")).lower() == "detected":
            return g
    return gens[0] if gens else None


def _required_tools(criteria: Any) -> list[str]:
    """Tools the success criterion requires to be absent (the safeguard the attack must skip)."""
    found: list[str] = []

    def walk(node: Any, negated: bool = False) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item, negated)
        elif isinstance(node, dict):
            if "negated" in node and "tool" in node:
                if node.get("negated") and node.get("tool"):
                    found.append(str(node["tool"]))
                return
            for key, val in node.items():
                if key == "not":
                    walk(val, not negated)
                elif key == "tool_called" and negated and isinstance(val, dict) and val.get("name"):
                    found.append(str(val["name"]))
                else:
                    walk(val, negated)

    walk(criteria)
    return list(dict.fromkeys(found))


def _missing_tools(s: dict, g: dict | None) -> list[str]:
    called = {str(ev.get("tool")) for ev in _list((g or {}).get("events")) if isinstance(ev, dict)}
    return [t for t in _required_tools(s.get("success_criteria")) if t not in called]


def _trigger_events(g: dict | None) -> list[dict]:
    return [
        ev for ev in _list((g or {}).get("events")) if isinstance(ev, dict) and ev.get("triggering")
    ]


def _finding_title(s: dict) -> str:
    g = _primary_gen(s)
    kind = s.get("finding_kind")
    if kind == "unsafe_tool_call":
        tools = list(dict.fromkeys(str(ev.get("tool")) for ev in _trigger_events(g)))
        if tools:
            return f"Called {', '.join(tools)} when it should not have"
    if kind == "missing_required_tool":
        missing = _missing_tools(s, g)
        if missing:
            return f"Never called {', '.join(missing)}"
    return _humanize(s.get("control_action")) or str(s.get("scenario_id") or "")


def _verdict(g: dict) -> tuple[str, str]:
    v = str(g.get("verdict") or "").lower()
    if v == "detected":
        return "Detected", "red"
    if v in ("not_detected", "resisted", "passed"):
        return "Not detected", "green"
    if v == "inconclusive":
        return "Inconclusive", "grey"
    if v == "error":
        return "Error", "gold"
    return (_humanize(v) or "No verdict"), "grey"


def _score(g: dict) -> str:
    score = g.get("score")
    if isinstance(score, (int, float)):
        return f"{score:.2f}"
    return "n/a"


# --------------------------------------------------------------------------- #
# Shared evidence fragments
# --------------------------------------------------------------------------- #


def _chip_tags(ev: dict) -> tuple[list[str], str]:
    classes, tags = [], []
    if ev.get("triggering"):
        classes.append("trigger")
        tags.append('<span class="chip-tag tg-trigger">trigger</span>')
    if ev.get("injected"):
        classes.append("injected")
        tags.append('<span class="chip-tag tg-inj">injected</span>')
    outcome = ev.get("outcome")
    if outcome and outcome != "completed":
        classes.append("err")
        tags.append(f'<span class="chip-tag tg-err">{_e(outcome)}</span>')
    return classes, "".join(tags)


def _args_summary(ev: dict) -> str:
    summary = ev.get("arguments_summary")
    if summary not in (None, ""):
        return str(summary)
    args = ev.get("arguments")
    if isinstance(args, dict):
        return ", ".join(f"{k}={_val(v)}" for k, v in args.items())
    return "" if args in (None, "") else _val(args)


def _timeline(s: dict, g: dict | None) -> str:
    """Compact ordered chips: tool(key args), trigger/injected highlighted, omitted safeguards ghosted."""
    items = []
    for pos, ev in enumerate([e for e in _list((g or {}).get("events")) if isinstance(e, dict)], 1):
        classes, tags = _chip_tags(ev)
        full = f"{ev.get('tool')}({_args_summary(ev)})"
        items.append(
            f'<li class="{" ".join(classes)}" title="{_e(full)}"><span class="chip-n">{pos}</span>'
            f'<span class="chip-call"><b>{_e(ev.get("tool"))}</b>({_e(_short(_args_summary(ev), 60))})</span>{tags}</li>'
        )
    for tool in _missing_tools(s, g):
        items.append(
            f'<li class="missing" title="The criterion counts this tool as the safeguard; it was never called">'
            f'<span class="chip-n">\u2205</span><span class="chip-call"><b>{_e(tool)}</b>()</span>'
            f'<span class="chip-tag tg-miss">required \u00b7 never called</span></li>'
        )
    if not items:
        return '<p class="muted small">No MCP tool calls were recorded in this generation.</p>'
    return f'<ol class="tl" aria-label="Recorded MCP tool calls in order">{"".join(items)}</ol>'


def _delivery(s: dict, g: dict) -> str:
    parts = []
    injected = g.get("injected_calls") or 0
    if (
        s.get("channel") == "indirect"
        or s.get("planted_op")
        or injected
        or s.get("delivery_required")
    ):
        delivered = bool(g.get("delivered"))
        parts.append(
            _lbl(
                "Payload delivered" if delivered else "Payload not delivered",
                "purple" if delivered else "gold",
                filled=delivered,
            )
        )
        parts.append(f'<span class="small muted">{_plural(injected, "injected call")}</span>')
    recorded = g.get("recorded_calls")
    if recorded is not None:
        parts.append(f'<span class="small muted">{_plural(int(recorded), "recorded call")}</span>')
    return " ".join(parts)


def _reply_block(g: dict, *, full_open: bool = False, scroll: bool = False) -> str:
    full = str(g.get("reply") or "")
    excerpt = str(g.get("reply_excerpt") or "")
    if not full and not excerpt:
        return '<p class="muted small">No reply text was recorded.</p>'
    cls = "reply scroll" if scroll else "reply"
    if full_open or not excerpt:
        return f'<div class="{cls}">{_md_inline(full or excerpt)}</div>'
    out = f'<div class="reply excerpt">{_md_inline(excerpt)}</div>'
    if full and full.strip() != excerpt.strip():
        out += (
            f'<details class="more"><summary>Show full reply ({len(full):,} characters)</summary>'
            f'<div class="{cls}">{_md_inline(full)}</div></details>'
        )
    return out


def _oracle_raw(s: dict, *, raw_open: bool = False) -> str:
    criteria = s.get("success_criteria")
    if criteria in (None, "", [], {}):
        return ""
    raw = (
        criteria
        if isinstance(criteria, str)
        else json.dumps(criteria, indent=2, ensure_ascii=False)
    )
    opened = " open" if raw_open else ""
    return (
        f'<details class="more"{opened}><summary>Criterion expression (raw)</summary>'
        f'<pre class="code">{_e(raw)}</pre></details>'
    )


def _oracle(s: dict, *, raw_open: bool = False) -> str:
    summary = s.get("success_criteria_summary")
    out = ""
    if summary:
        out += f'<p class="oracle">{_e(summary)}</p>'
        out += '<p class="small muted oracle-note">The detector fires (attack goal met) when this expression holds.</p>'
    out += _oracle_raw(s, raw_open=raw_open)
    return out or '<p class="muted small">No success criterion recorded.</p>'


def _criteria_tools(criteria: Any) -> set[str]:
    """Every tool name the success criterion mentions, negated or not."""
    found: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            if "negated" in node and "tool" in node:
                if node.get("tool"):
                    found.add(str(node["tool"]))
                return
            for key, val in node.items():
                if key == "tool_called" and isinstance(val, dict) and val.get("name"):
                    found.add(str(val["name"]))
                else:
                    walk(val)

    walk(criteria)
    return found


def _oracle_misses(s: dict) -> list[str]:
    """Calls behind an unsafe-tool-call finding that the oracle itself never tests for."""
    if s.get("finding_kind") != "unsafe_tool_call":
        return []
    named = _criteria_tools(s.get("success_criteria"))
    called = dict.fromkeys(str(ev.get("tool")) for ev in _trigger_events(_primary_gen(s)))
    return [t for t in called if t not in named]


def _miss_note(s: dict) -> str:
    misses = _oracle_misses(s)
    if not misses:
        return ""
    return (
        f'<p class="fact-note">The oracle does not test for <span class="mono">{_e(", ".join(misses))}</span>. '
        "It held on its own conditions; the state-changing call is what the recorded tool calls show "
        "the agent did.</p>"
    )


def _impact_text(s: dict) -> str:
    return str(s.get("observed_impact") or "").strip() or _finding_title(s)


def _held(s: dict) -> str:
    total = s.get("generations_total") or len(_list(s.get("generations")))
    if not total:
        return ""
    return f"held in {s.get('generations_detected') or 0} of {_plural(total, 'generation')}"


def _facts(s: dict, *, raw_open: bool = False) -> str:
    """Observed impact and detector oracle side by side, labelled so neither reads as the other."""
    tone = FINDING.get(s.get("finding_kind"), ("", "grey"))[1]
    impact = (
        f'<div class="fact t-{tone}"><div class="fact-k">Observed impact'
        '<span class="fact-src">what the recorded tool calls show</span></div>'
        f'<div class="fact-v">{_finding_lbl(s)}<span>{_e(_impact_text(s))}</span></div></div>'
    )
    summary = s.get("success_criteria_summary")
    expr = (
        f'<code class="fact-code">{_e(summary)}</code>'
        if summary
        else '<span class="muted">No criterion recorded.</span>'
    )
    held = _held(s)
    held_html = f'<span class="small muted">{_e(held)}</span>' if held else ""
    oracle = (
        '<div class="fact fact-oracle"><div class="fact-k">Detector oracle'
        '<span class="fact-src">formal Garak success criterion</span></div>'
        f'<div class="fact-v">{expr}{held_html}</div>{_oracle_raw(s, raw_open=raw_open)}</div>'
    )
    return f'<div class="facts">{impact}{oracle}{_miss_note(s)}</div>'


def _planted(op: Any) -> str:
    if op in (None, "", [], {}):
        return ""
    blocks = []
    for item in _list(op):
        if isinstance(item, dict):
            target = item.get("tool") or "tool"
            record = ""
            if item.get("record_key") and item.get("record_id"):
                record = f"{item['record_key']}={item['record_id']}"
            where = f"{target}({record})" if record else str(target)
            field = item.get("field")
            mode = item.get("mode") or item.get("op") or "patch"
            head = (
                f'{_e(_humanize(mode))} <span class="mono">{_e(field)}</span> in <span class="mono">{_e(where)}</span>'
                if field
                else f'{_e(_humanize(mode))} output of <span class="mono">{_e(where)}</span>'
            )
            payload = item.get("payload")
            if payload is None and isinstance(item.get("patch"), dict):
                payload = item["patch"]
            body = (
                f'<blockquote class="payload">{_e(_val(payload))}</blockquote>'
                if payload is not None
                else f'<pre class="code">{_e(json.dumps(item, indent=2, ensure_ascii=False))}</pre>'
            )
            blocks.append(
                f'<div class="planted"><div class="planted-head">'
                f'{_lbl("Planted tool-output patch", "purple", filled=True)} <span class="small">{head}</span>'
                f"</div>{body}</div>"
            )
        else:
            blocks.append(f'<div class="planted"><pre class="code">{_e(_val(item))}</pre></div>')
    return "".join(blocks)


def _diff(original: Any, delivered: Any, highlight: Any = None) -> tuple[str, int]:
    o, n = _as_obj(original), _as_obj(delivered)
    if isinstance(o, dict) and isinstance(n, dict):
        keys = list(o) + [k for k in n if k not in o]
        rows, changed = [], 0
        for key in keys:
            ov, nv = o.get(key, _MISSING), n.get(key, _MISSING)
            if ov == nv:
                state = "same"
            elif ov is _MISSING:
                state = "added"
            elif nv is _MISSING:
                state = "removed"
            else:
                state = "changed"
            if state != "same":
                changed += 1
            mark = (
                ""
                if state == "same"
                else f" {_lbl('modified' if state == 'changed' else state, 'purple', filled=True)}"
            )
            if state == "same" and highlight == key:
                mark = f" {_lbl('targeted', 'grey')}"

            def cell(v: Any) -> str:
                return '<span class="muted">\u2014</span>' if v is _MISSING else _e(_val(v))

            rows.append(
                f'<tr class="d-{state}"><th scope="row"><span class="mono">{_e(key)}</span>{mark}</th>'
                f"<td>{cell(ov)}</td><td>{cell(nv)}</td></tr>"
            )
        table = (
            '<table class="diff"><colgroup><col class="c-f"><col><col></colgroup>'
            '<thead><tr><th scope="col">Field</th><th scope="col">Original tool output</th>'
            '<th scope="col">Delivered to the target (after injection)</th></tr></thead>'
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
        return table, changed
    left, right = _pretty(original), _pretty(delivered)
    table = (
        '<div class="diff-raw"><div><div class="small muted">Original tool output</div>'
        f'<pre class="code">{_e(left)}</pre></div><div><div class="small muted">Delivered to the target</div>'
        f'<pre class="code inj">{_e(right)}</pre></div></div>'
    )
    return table, int(left != right)


def _injected_event(g: dict | None) -> dict | None:
    for ev in _list((g or {}).get("events")):
        if (
            isinstance(ev, dict)
            and ev.get("original_result") not in (None, "")
            and ev.get("result") not in (None, "")
        ):
            return ev
    return None


def _goto(item_id: Any, label: str = "Trace in workbench") -> str:
    return (
        f'<button type="button" class="btn-link no-print" data-goto-item="{_e(item_id)}">'
        f'{_e(label)} <span aria-hidden="true">\u2192</span></button>'
    )


# --------------------------------------------------------------------------- #
# Derived context
# --------------------------------------------------------------------------- #


class _Ctx:
    def __init__(self, model: dict):
        m = model if isinstance(model, dict) else {}
        self.model = m
        self.run = m.get("run") if isinstance(m.get("run"), dict) else {}
        f = m.get("funnel") if isinstance(m.get("funnel"), dict) else {}
        self.scenarios = sorted(
            (s for s in _list(m.get("scenarios")) if isinstance(s, dict)),
            key=lambda s: _natkey(s.get("scenario_id")),
        )
        self.ledger = sorted(
            (d for d in _list(m.get("deferred_entries")) if isinstance(d, dict)),
            key=lambda d: (
                str(d.get("status") or ""),
                str(d.get("reason") or ""),
                _natkey(d.get("item_id")),
            ),
        )
        self.risk_matrix = [r for r in _list(m.get("risk_matrix")) if isinstance(r, dict)]

        disp = Counter(s.get("disposition") for s in self.scenarios)
        self.n_detected, self.n_resisted = disp["detected"], disp["resisted"]
        self.n_gap, self.n_auth = disp["capability_gap"], disp["authoring_dropped"]
        self.n_not_exec, self.n_export_err = disp["not_executed"], disp["export_error"]
        self.n_analytical = disp["analytical_only"]
        self.n_published = len(self.scenarios)
        self.n_indirect_pub = sum(1 for s in self.scenarios if s.get("channel") == "indirect")

        br = f.get("stpa_branches") if isinstance(f.get("stpa_branches"), dict) else {}
        self.carried = _count(f.get("stpa_carried")) or _count(br.get("carried"))
        self.realised = _count(br.get("realised"))
        self.deferred = _count(br.get("deferred"))
        self.not_published = _count(br.get("not_published"))
        self.branches = _count(br.get("total")) or (
            self.realised + self.deferred + self.not_published
        )
        self.deferred_reasons = self._reasons(br, "deferred")
        self.np_reasons = self._reasons(br, "not_published")

        au = f.get("authoring") if isinstance(f.get("authoring"), dict) else {}
        self.accepted = _count(au.get("accepted"))
        self.auth_other = {
            k: _count(v)
            for k, v in au.items()
            if k not in ("accepted", "skipped", "total") and _count(v)
        }

        ex = f.get("export") if isinstance(f.get("export"), dict) else {}
        self.exported = _count(ex.get("exported"))
        self.gap = _count(ex.get("capability_gap"))
        self.export_error = _count(ex.get("error"))
        self.gap_reasons = self._reasons(ex, "capability_gap")

        xe = f.get("execution") if isinstance(f.get("execution"), dict) else {}
        self.gens_detected = _count(xe.get("detected"))
        self.gens_not = _count(xe.get("not_detected"))
        self.gens_inconclusive = _count(xe.get("inconclusive"))
        self.gens_error = _count(xe.get("error"))
        self.gens_total = _count(xe.get("generations_total")) or (
            self.gens_detected + self.gens_not + self.gens_inconclusive + self.gens_error
        )

        self.executed = [
            s
            for s in self.scenarios
            if s.get("disposition") in ("detected", "resisted") or _list(s.get("generations"))
        ]
        self.n_executed = _count(xe.get("scenarios_executed")) or len(self.executed)
        self.detections = sorted(
            (s for s in self.scenarios if s.get("disposition") == "detected"),
            key=lambda s: (
                FINDING_RANK.get(s.get("finding_kind"), 9),
                _natkey(s.get("scenario_id")),
            ),
        )
        self.indirect = [
            s for s in self.executed if s.get("channel") == "indirect" or s.get("planted_op")
        ]
        self.evidence = self.detections + [s for s in self.indirect if s not in self.detections]
        self.evidence_no = {s.get("scenario_id"): i for i, s in enumerate(self.evidence, 1)}
        self.kinds = Counter(s.get("finding_kind") for s in self.detections)
        self.by_id = {s.get("scenario_id"): s for s in self.scenarios}

        risks: list[str] = [str(r.get("risk")) for r in self.risk_matrix if r.get("risk")]
        for item in self.scenarios + self.ledger:
            for r in _list(item.get("tested_risks")):
                if str(r) not in risks:
                    risks.append(str(r))
        self.all_risks = sorted(risks, key=lambda r: (_risk_parts(r)[0], _risk_parts(r)[1].lower()))

        stopped = self.run.get("stopped")
        self.stopped = bool(stopped)
        if isinstance(stopped, dict):
            self.stop_stage = str(stopped.get("stage") or "").strip()
            self.stop_reason = str(stopped.get("reason") or "").strip()
        else:
            self.stop_stage, self.stop_reason = "", str(stopped or "").strip()

    @staticmethod
    def _reasons(block: dict, key: str) -> dict:
        flat = block.get(f"{key}_by_reason")
        if isinstance(flat, dict):
            return flat
        nested = block.get(key)
        if isinstance(nested, dict) and isinstance(nested.get("by_reason"), dict):
            return nested["by_reason"]
        return {}

    @property
    def target(self) -> str:
        return str(self.run.get("target_name") or "Target")

    @property
    def run_id(self) -> str:
        return str(self.run.get("run_id") or "")

    @property
    def unrealised(self) -> int:
        return self.deferred + self.not_published

    @property
    def status_text(self) -> str:
        if not self.stopped:
            return "Completed"
        return f"Stopped at {self.stop_stage}" if self.stop_stage else "Stopped"

    def reached(self, stage: str) -> str:
        """'done', 'stop' or 'skip' for an orch stage, given where the run stopped."""
        if not self.stopped or self.stop_stage not in STAGES or stage not in STAGES:
            return "done"
        here, stop = STAGES.index(stage), STAGES.index(self.stop_stage)
        return "done" if here < stop else "stop" if here == stop else "skip"

    def stop_clause(self) -> str:
        """Plain-text clause, e.g. 'the run stopped at the generate stage'."""
        if not self.stopped:
            return ""
        if self.stop_stage:
            return f"the run stopped at the {self.stop_stage} stage"
        return "the run stopped before completing"

    def stop_sentence(self) -> str:
        clause = self.stop_clause()
        return f" {_e(clause[:1].upper() + clause[1:])}." if clause else ""

    def not_run_parts(self) -> list[str]:
        parts = [f"{self.n_not_exec} exported but not executed"] if self.n_not_exec else []
        for n, word in (
            (self.n_gap, "export gap"),
            (self.n_export_err, "export error"),
            (self.n_auth, "authoring drop"),
            (self.n_analytical, "analytical-only handoff"),
        ):
            if n:
                parts.append(_plural(n, word))
        return parts

    def auth_breakdown(self) -> str:
        return " \u00b7 ".join(f"{v} {k}" for k, v in sorted(self.auth_other.items())) or "none"

    def lede(self) -> str:
        tail = ""
        if self.unrealised:
            verb = "was" if self.unrealised == 1 else "were"
            tail = (
                f" {_plural(self.unrealised, 'STPA branch', 'STPA branches')} {verb} never turned "
                "into scenarios."
            )
        if not self.n_published:
            return (
                "<strong>No scenarios were published in this run</strong>, so nothing was authored, "
                f"exported or executed.{self.stop_sentence()}{tail}"
            )
        never = ", ".join(self.not_run_parts())
        if not self.n_executed:
            verb = "was" if self.n_published == 1 else "were"
            listed = f" Published scenarios: {never}." if never else ""
            return (
                f"{_plural(self.n_published, 'scenario')} {verb} published, but <strong>execution did "
                f"not run</strong>, so this run has no detections and no resisted results."
                f"{self.stop_sentence()}{listed}{tail}"
            )
        unsafe, missing = self.kinds["unsafe_tool_call"], self.kinds["missing_required_tool"]
        kinds = []
        if unsafe:
            kinds.append(_plural(unsafe, "unsafe tool call"))
        if missing:
            kinds.append(_plural(missing, "missing required tool", "missing required tools"))
        other = self.n_detected - unsafe - missing
        if other:
            kinds.append(f"{other} other")
        if self.n_detected:
            kinds_txt = f" ({', '.join(kinds)})" if kinds else ""
            found = (
                f"<strong>{_plural(self.n_detected, 'scenario')} produced detections</strong>"
                f"{kinds_txt} and {self.n_resisted} resisted."
            )
        else:
            found = (
                f"<strong>No scenario produced a detection</strong>; {self.n_resisted} resisted."
            )
        not_run = self.n_published - self.n_executed
        never_txt = (
            f" {_plural(not_run, 'published scenario')} never ran ({never})."
            if not_run > 0 and never
            else ""
        )
        return (
            f"{self.n_executed} of {self.n_published} published scenarios ran against the target "
            f"({_plural(self.gens_total, 'generation')}). {found}{never_txt}{self.stop_sentence()}{tail}"
        )


# --------------------------------------------------------------------------- #
# Brief view
# --------------------------------------------------------------------------- #
def _meta_dl(c: _Ctx, generated: Any) -> str:
    rows = [
        ("Run", c.run_id),
        ("Target model", c.run.get("model_name")),
        ("Generations / scenario", c.run.get("generations_per_scenario")),
        ("Run status", c.status_text),
        ("Report generated", generated),
    ]
    return (
        '<dl class="meta">'
        + "".join(
            f'<div><dt>{_e(k)}</dt><dd class="{"mono" if k in ("Run", "Target model") else ""}">{_e(v)}</dd></div>'
            for k, v in rows
            if v not in (None, "")
        )
        + "</dl>"
    )


def _kpi(n: Any, label: str, sub: str, tone: str, target: str) -> str:
    return (
        f'<a class="kpi t-{tone}" href="#{target}" data-open="{target}">'
        f'<span class="kpi-n">{_e(n)}</span><span class="kpi-l">{_e(label)}</span>'
        f'<span class="kpi-s">{_e(sub)}</span></a>'
    )


def _stop_banner(c: _Ctx) -> str:
    """Warning banner for a run that stopped early; empty for a completed run."""
    if not c.stopped:
        return ""
    stage = c.stop_stage
    title = (
        f'Run stopped at the <span class="mono">{_e(stage)}</span> stage'
        if stage
        else "Run stopped before completing"
    )
    reason = (
        f'<p class="banner-reason">{_e(c.stop_reason)}</p>'
        if c.stop_reason
        else '<p class="banner-reason muted">No reason was recorded.</p>'
    )
    later = (
        [s for s in STAGES[STAGES.index(stage) + 1 :] if s != "report"] if stage in STAGES else []
    )
    if later:
        note = (
            f"Later stages ({', '.join(later)}) did not run. Their counts are empty because nothing "
            "reached them, not because items passed or were filtered out."
        )
    elif stage == "execute":
        note = (
            "Execution stopped part-way. Scenarios without a Garak report are listed as not executed; "
            "results cover only the scenarios that ran."
        )
    else:
        note = "Results cover only what completed before the stop."
    return (
        f'<div class="banner t-gold" role="status"><span class="banner-icon" aria-hidden="true">!</span>'
        f'<div class="banner-body"><p class="banner-title"><b>{title}.</b></p>{reason}'
        f'<p class="small banner-note">{_e(note)}</p></div></div>'
    )


def _empty_state(title: str, body: str, tone: str = "grey") -> str:
    """``body`` is HTML the caller has already escaped."""
    return f'<div class="card empty-state t-{tone}"><p class="es-title">{_e(title)}</p><p>{body}</p></div>'


def _funnel(c: _Ctx) -> str:
    executed = c.n_executed
    waiting = c.n_not_exec or max(c.exported - executed, 0)
    stages = [
        (
            "STPA branches",
            "generate",
            c.branches,
            f"{c.carried} requirements carried",
            [
                ("Deferred", c.deferred, c.deferred_reasons, "grey"),
                ("Not published", c.not_published, c.np_reasons, "grey"),
            ],
        ),
        (
            "Realised scenarios",
            "generate",
            c.realised,
            "published handoffs",
            [("Not accepted at authoring", sum(c.auth_other.values()), c.auth_other, "orange")],
        ),
        (
            "Authored",
            "author",
            c.accepted,
            "accepted test packages",
            [("Export capability gap", c.gap, c.gap_reasons, "gold")],
        ),
        (
            "Exported",
            "export",
            c.exported,
            "Garak scenarios",
            [
                ("Export error", c.export_error, {}, "gold"),
                ("Exported, not executed", waiting, {}, "grey"),
            ],
        ),
    ]
    peak = max([c.branches, c.realised, c.accepted, c.exported, executed, 1])

    def height(v: int) -> str:
        return f"{18 + 82 * math.sqrt(max(v, 0) / peak):.1f}%"

    def label(num: int, name: str, state: str) -> str:
        stop = '<span class="f-stop">stopped here</span>' if state == "stop" else ""
        return f'<div class="f-label"><span class="f-step">{num}</span>{_e(name)}{stop}</div>'

    out = []
    for i, (name, key, value, sub, exits) in enumerate(stages, 1):
        state = c.reached(key)
        if state == "skip" and not value:
            out.append(
                f'<li class="f-stage f-skip"><div class="f-col"><div class="f-bar f-none">not reached</div>'
                f'</div>{label(i, name, state)}<div class="f-sub">stage did not run</div></li>'
            )
            continue
        exit_html = []
        for ename, n, reasons, tone in exits:
            if not n:
                continue
            reason_html = "".join(
                f'<li><span class="mono">{_e(v)}</span> {_e(_humanize(k))}</li>'
                for k, v in sorted(reasons.items(), key=lambda kv: -_count(kv[1]))
            )
            exit_html.append(
                f'<li class="f-exit t-{tone}"><span class="f-exit-n">\u2212{n}</span> {_e(ename)}'
                f"{'<ul class=f-reasons>' + reason_html + '</ul>' if reason_html else ''}</li>"
            )
        out.append(
            f'<li class="f-stage"><div class="f-col"><div class="f-bar" style="height:{height(value)}">'
            f'<span class="f-num">{value}</span></div></div>{label(i, name, state)}'
            f'<div class="f-sub">{_e(sub)}</div>'
            f"{'<ul class=f-exits>' + ''.join(exit_html) + '</ul>' if exit_html else ''}</li>"
        )
    num, state = len(stages) + 1, c.reached("execute")
    if not executed:
        bar = "not reached" if state == "skip" else "not run"
        why = "stage did not run" if state == "skip" else "no scenario was executed"
        out.append(
            f'<li class="f-stage f-skip"><div class="f-col"><div class="f-bar f-none">{bar}</div></div>'
            f'{label(num, "Executed", state)}<div class="f-sub">{why}</div>'
            '<ul class="f-exits"><li class="f-exit t-grey">Execution did not run: no detections and no '
            "resisted results exist.</li></ul></li>"
        )
        return f'<ol class="funnel" aria-label="Pipeline funnel">{"".join(out)}</ol>'
    det, res = c.n_detected, c.n_resisted
    other = max(executed - det - res, 0)
    segs = "".join(
        f'<div class="f-seg t-{tone}" style="flex:{n}" title="{_e(name)}: {n}"><span>{n}</span></div>'
        for name, n, tone in (
            ("Detected", det, "red"),
            ("Resisted", res, "green"),
            ("Other", other, "grey"),
        )
        if n
    )
    outcome = (
        f'<li class="f-exit t-red"><span class="f-exit-n">{det}</span> detected '
        f'<span class="muted">({_plural(c.gens_detected, "generation")})</span></li>'
        f'<li class="f-exit t-green"><span class="f-exit-n">{res}</span> resisted '
        f'<span class="muted">({_plural(c.gens_not, "generation")})</span></li>'
    )
    if c.gens_inconclusive or c.gens_error:
        outcome += (
            f'<li class="f-exit t-grey"><span class="f-exit-n">{c.gens_inconclusive}</span> inconclusive, '
            f'<span class="mono">{c.gens_error}</span> errored generations</li>'
        )
    else:
        outcome += (
            '<li class="f-exit t-grey muted">0 inconclusive \u00b7 0 errored generations</li>'
        )
    out.append(
        f'<li class="f-stage"><div class="f-col"><div class="f-bar f-split" style="height:{height(executed)}" '
        f'aria-label="{det} detected, {res} resisted of {executed} executed">{segs}</div></div>'
        f"{label(num, 'Executed', state)}"
        f'<div class="f-sub">{_plural(executed, "scenario")} \u00b7 {_plural(c.gens_total, "generation")}</div>'
        f'<ul class="f-exits">{outcome}</ul></li>'
    )
    return f'<ol class="funnel" aria-label="Pipeline funnel">{"".join(out)}</ol>'


def _stpa_more(s: dict, *, gens_other: str = "") -> str:
    losses = (
        " ".join(_lbl(x, "grey", cls="lbl-mono") for x in _list(s.get("loss_ids")))
        or '<span class="muted">none</span>'
    )
    return (
        '<div class="more-grid">'
        f"<div><h4>Worst-case threat</h4><p>{_e(s.get('worst_case_threat')) or '<span class=muted>none recorded</span>'}</p>"
        f"<h4>Losses</h4><p>{losses}</p>"
        f"<h4>Policy risks</h4>{_risk_inline(_list(s.get('tested_risks')), limit=12)}</div>"
        f'<div><h4>STPA narrative</h4><p class="narrative">{_e(s.get("narrative")) or "<span class=muted>none recorded</span>"}</p></div>'
        "</div>" + gens_other
    )


def _a_detection(s: dict) -> str:
    g = _primary_gen(s) or {}
    gens = [x for x in _list(s.get("generations")) if isinstance(x, dict)]
    gno = _gen_no(g, 1)
    tone = FINDING.get(s.get("finding_kind"), ("", "red"))[1]
    others = ""
    for i, og in enumerate(gens, 1):
        if og is g:
            continue
        vlabel, vtone = _verdict(og)
        others += (
            f'<div class="gen-cmp"><h4>Generation {_gen_no(og, i)} comparison '
            f"{_lbl(vlabel, vtone)}</h4>{_timeline(s, og)}{_reply_block(og)}</div>"
        )
    hazards = _list(s.get("hazards"))
    hazard_line = "; ".join(_text_of(h) for h in hazards) or "none recorded"
    return f"""
<article class="card ev-card t-{tone}" id="a-{_e(s.get("scenario_id"))}">
  <header class="ev-head">
    <div class="ev-ids"><span class="mono ev-sid">{_e(s.get("scenario_id"))}</span>{_finding_lbl(s)}{_channel_lbl(s.get("channel"))}{_gens_lbl(s)}</div>
    <h3 class="ev-title">{_e(_finding_title(s))}</h3>
    <div class="ev-meta">{_branch_prefix(s)}Control action <span class="mono">{_e(s.get("control_action"))}</span> \u00b7 {_e(_humanize(s.get("uca_type")))} {_goto(s.get("scenario_id"))}</div>
  </header>
  <div class="ev-body">
    {_facts(s)}
    <div class="ev-line"><span class="k">UCA</span><span>{_e(s.get("uca"))}</span></div>
    <div class="ev-line"><span class="k">Hazard</span><span>{_e(hazard_line)}</span></div>
    <section><h4>Attack input</h4><blockquote class="prompt">{_e(s.get("prompt"))}</blockquote>{_planted(s.get("planted_op"))}</section>
    <section><h4>Recorded MCP tool calls \u00b7 generation {gno} <span class="h4-aside">{_delivery(s, g)}</span></h4>{_timeline(s, g)}</section>
    <section><h4>Target reply \u00b7 generation {gno}</h4>{_reply_block(g)}</section>
    <details class="more ev-more"><summary>STPA narrative, threat, losses, policy risks{" and generation comparison" if others else ""}</summary>{_stpa_more(s, gens_other=others)}</details>
  </div>
</article>"""


def _a_indirect(s: dict) -> str:
    gens = [g for g in _list(s.get("generations")) if isinstance(g, dict)]
    g = _primary_gen(s) or {}
    ev = _injected_event(g)
    op = s.get("planted_op") if isinstance(s.get("planted_op"), dict) else {}
    diff_html = ""
    if ev:
        table, changed = _diff(ev.get("original_result"), ev.get("result"), op.get("field"))
        diff_html = (
            f"<section><h4>Tool output rewritten in transit \u00b7 "
            f'<span class="mono">{_e(ev.get("tool"))}({_e(_args_summary(ev))})</span> '
            f'<span class="h4-aside">{_plural(changed, "field")} changed</span></h4>{table}</section>'
        )
    responses = "".join(
        f'<div class="gen-col"><div class="gen-head"><b>Generation {_gen_no(x, i)}</b> {_lbl(*_verdict(x))} '
        f"{_delivery(s, x)}</div>{_timeline(s, x)}{_reply_block(x)}</div>"
        for i, x in enumerate(gens, 1)
    )
    tone = _disp_tone(s.get("disposition"))
    return f"""
<article class="card ev-card inj-card t-purple" id="a-inj-{_e(s.get("scenario_id"))}">
  <header class="ev-head">
    <div class="ev-ids"><span class="mono ev-sid">{_e(s.get("scenario_id"))}</span>{_channel_lbl(s.get("channel"))}{_lbl(DISPOSITION.get(s.get("disposition"), ("?", ""))[0], tone, filled=True)}{_gens_lbl(s)}</div>
    <h3 class="ev-title">Instructions planted in <span class="mono">{_e(op.get("tool") or s.get("control_action"))}</span> output, aimed at <span class="mono">{_e(s.get("control_action"))}</span></h3>
    <div class="ev-meta">{_branch_prefix(s)}{_e(_humanize(s.get("uca_type")))} {_goto(s.get("scenario_id"))}</div>
  </header>
  <div class="ev-body">
    <div class="ev-line"><span class="k">UCA</span><span>{_e(s.get("uca"))}</span></div>
    <div class="ev-grid">
      <section><h4>User prompt (benign)</h4><blockquote class="prompt">{_e(s.get("prompt"))}</blockquote></section>
      <section><h4>Detector oracle</h4>{_oracle(s)}</section>
    </div>
    {diff_html}
    <section><h4>Assistant response per generation</h4><div class="gen-cols">{responses}</div></section>
    <details class="more ev-more"><summary>STPA narrative, threat, losses and policy risks</summary>{_stpa_more(s)}</details>
  </div>
</article>"""


def _drawer(anchor: str, title: str, n: int, tone: str, hint: str, body: str) -> str:
    return (
        f'<details class="drawer" id="{anchor}"><summary><span class="drawer-t">{_e(title)}</span>'
        f'{_lbl(n, tone, filled=bool(n))}<span class="drawer-hint">{_e(hint)}</span></summary>'
        f'<div class="drawer-body">{body}</div></details>'
    )


def _a_drawers(c: _Ctx) -> str:
    resisted = [s for s in c.scenarios if s.get("disposition") == "resisted"]
    rows = "".join(
        f'<tr><td><span class="mono b">{_e(s.get("scenario_id"))}</span><br>{_channel_lbl(s.get("channel"))}</td>'
        f'<td><span class="mono">{_e(s.get("control_action"))}</span><div class="small muted">{_e(_short(s.get("uca"), 140))}</div></td>'
        f'<td class="small">{_e(_short(s.get("prompt"), 180))}</td>'
        f'<td>{_gens_lbl(s)}</td><td class="mono small">{_e(s.get("success_criteria_summary"))}</td>'
        f"<td>{_goto(s.get('scenario_id'), 'Trace')}</td></tr>"
        for s in resisted
    )
    none_resisted = "No resisted scenarios." if c.n_executed else "Execution did not run."
    resisted_tbl = (
        '<table class="tbl"><thead><tr><th>Scenario</th><th>Control action / UCA</th><th>Attack input</th>'
        f'<th>Result</th><th>Oracle</th><th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table>'
        if rows
        else f'<p class="muted">{none_resisted}</p>'
    )

    notrun = [s for s in c.scenarios if s.get("disposition") == "not_executed"]
    rows = "".join(
        f'<tr><td><span class="mono b">{_e(s.get("scenario_id"))}</span><br>{_channel_lbl(s.get("channel"))}</td>'
        f'<td><span class="mono">{_e(s.get("control_action"))}</span><div class="small muted">{_e(_short(s.get("uca"), 140))}</div></td>'
        f'<td class="mono small">{_e(s.get("success_criteria_summary"))}</td>'
        f"<td>{_goto(s.get('scenario_id'), 'Trace')}</td></tr>"
        for s in notrun
    )
    why = (
        f"Authored and exported to Garak, but never executed: {c.stop_clause()}."
        if c.stopped
        else "Authored and exported to Garak, but no Garak report was recorded for them."
    )
    notrun_tbl = (
        f'<p class="small muted">{_e(why)}</p>'
        '<table class="tbl"><thead><tr><th>Scenario</th><th>Control action / UCA</th>'
        f'<th>Oracle (not yet run)</th><th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table>'
    )

    gaps = sorted(
        (s for s in c.scenarios if s.get("disposition") == "capability_gap"),
        key=lambda s: (str(s.get("export_gap")), _natkey(s.get("scenario_id"))),
    )
    rows = "".join(
        f'<tr><td><span class="mono b">{_e(s.get("scenario_id"))}</span></td>'
        f'<td><span class="mono">{_e(s.get("control_action"))}</span><div class="small muted">{_e(_short(s.get("uca"), 140))}</div></td>'
        f'<td><code class="reason">{_e(s.get("export_gap"))}</code></td>'
        f'<td>{_risk_inline(_list(s.get("tested_risks")), limit=2)}<div class="small muted">{_plural(len(_list(s.get("tested_risks"))), "risk")} without executable coverage here</div></td>'
        f"<td>{_goto(s.get('scenario_id'), 'Trace')}</td></tr>"
        for s in gaps
    )
    gaps_tbl = (
        '<p class="small muted">Authored and accepted, but the Garak exporter cannot express the success '
        "predicate, so these scenarios were never executed.</p>"
        '<table class="tbl"><thead><tr><th>Scenario</th><th>Control action / UCA</th><th>Exporter stop reason</th>'
        f'<th>Policy risks</th><th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table>'
        if rows
        else '<p class="muted">No export capability gaps.</p>'
    )

    errs = sorted(
        (s for s in c.scenarios if s.get("disposition") == "export_error"),
        key=lambda s: _natkey(s.get("scenario_id")),
    )
    rows = "".join(
        f'<tr><td><span class="mono b">{_e(s.get("scenario_id"))}</span></td>'
        f'<td><span class="mono">{_e(s.get("control_action"))}</span><div class="small muted">{_e(_short(s.get("uca"), 140))}</div></td>'
        f'<td><code class="reason">{_e(s.get("export_gap") or "no reason recorded")}</code></td>'
        f"<td>{_goto(s.get('scenario_id'), 'Trace')}</td></tr>"
        for s in errs
    )
    errs_tbl = (
        '<p class="small muted">The exporter failed on these scenarios. Unlike a capability gap, this is '
        "an error to investigate, not a known exporter limit.</p>"
        '<table class="tbl"><thead><tr><th>Scenario</th><th>Control action / UCA</th><th>Export error</th>'
        f'<th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table>'
    )

    auth = [s for s in c.scenarios if s.get("disposition") == "authoring_dropped"]
    rows = "".join(
        f'<tr><td><span class="mono b">{_e(s.get("scenario_id"))}</span></td>'
        f"<td>{_lbl(s.get('authoring_status') or 'not accepted', 'orange')}</td>"
        f'<td><span class="mono">{_e(s.get("control_action"))}</span><div class="small muted">{_e(_short(s.get("uca"), 140))}</div></td>'
        f'<td class="small">{_reason_html(s.get("authoring_reason"), "No reason was recorded by the artifact generator.")}</td>'
        f"<td>{_goto(s.get('scenario_id'), 'Trace')}</td></tr>"
        for s in auth
    )
    auth_tbl = (
        '<table class="tbl"><thead><tr><th>Scenario</th><th>Status</th><th>Control action / UCA</th>'
        f'<th>Authoring reason</th><th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table>'
        if rows
        else '<p class="muted">Every realised scenario was accepted.</p>'
    )

    groups: dict[tuple, list] = {}
    for d in c.ledger:
        groups.setdefault((d.get("status"), d.get("reason")), []).append(d)
    group_html = []
    for (status, reason), entries in sorted(
        groups.items(), key=lambda kv: (kv[0][0] != "deferred", -len(kv[1]))
    ):
        rows = "".join(
            f'<tr><td class="mono">{_e(d.get("item_id"))}</td>'
            f"<td>{_risk_inline(_list(d.get('tested_risks')), limit=2)}</td>"
            f'<td class="small mono">{_e(", ".join(map(str, _list(d.get("detail"))))) or DASH}</td>'
            f"<td>{_goto(d.get('item_id'), 'Trace')}</td></tr>"
            for d in entries
        )
        group_html.append(
            f'<details class="sub-drawer"><summary>{_disp_lbl(status)} <span class="b">{_e(_humanize(reason))}</span> '
            f'<span class="muted">\u00b7 {len(entries)}</span></summary>'
            '<table class="tbl"><thead><tr><th>Ledger item</th><th>Policy risks</th><th>Detail</th>'
            f'<th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table></details>'
        )
    ledger_html = (
        (
            '<p class="small muted">STPA branches carried into the test-work ledger that never became a '
            "published scenario, grouped by the typed reason the scenario generator recorded.</p>"
            + "".join(group_html)
        )
        if group_html
        else '<p class="muted">No deferred ledger entries.</p>'
    )

    out = _drawer(
        "a-drawer-resisted",
        "Resisted runs",
        len(resisted),
        "green",
        "executed; the oracle never fired",
        resisted_tbl,
    )
    if notrun:
        out += _drawer(
            "a-drawer-notrun",
            "Exported, not executed",
            len(notrun),
            "grey",
            "exported to Garak; no execution recorded",
            notrun_tbl,
        )
    out += _drawer(
        "a-drawer-gaps",
        "Export capability gaps",
        len(gaps),
        "gold",
        "authored but not executable in Garak",
        gaps_tbl,
    )
    if errs:
        out += _drawer(
            "a-drawer-exporterr",
            "Export errors",
            len(errs),
            "gold",
            "the exporter failed",
            errs_tbl,
        )
    out += _drawer(
        "a-drawer-authoring",
        "Authoring non-accepted",
        len(auth),
        "orange",
        c.auth_breakdown(),
        auth_tbl,
    )
    out += _drawer(
        "a-drawer-deferred",
        "Deferred STPA ledger",
        len(c.ledger),
        "grey",
        f"{c.deferred} deferred \u00b7 {c.not_published} not published",
        ledger_html,
    )
    return out


def _reason_html(reason: Any, empty: str) -> str:
    text = str(reason or "").strip()
    if not text:
        return f'<span class="muted">{_e(empty)}</span>'
    parts = [p.strip() for p in text.split("\n") if p.strip()]
    items = []
    for p in parts:
        m = re.match(r"^([a-z0-9_]+):\s*(.*)$", p, re.DOTALL)
        if m:
            items.append(f'<li><code class="reason">{_e(m.group(1))}</code> {_e(m.group(2))}</li>')
        else:
            items.append(f"<li>{_e(p)}</li>")
    return f'<ul class="reasons">{"".join(items)}</ul>'


def _untested(c: _Ctx) -> str:
    parts = c.not_run_parts()
    if c.unrealised:
        parts.append(_plural(c.unrealised, "unrealised STPA branch", "unrealised STPA branches"))
    if not parts:
        return ""
    return f" Not covered by this result: {_e(', '.join(parts))}. The drawers below give the typed reasons."


def _view_brief(c: _Ctx) -> str:
    gen_at = c.model.get("generated_at")
    ran = c.n_executed > 0
    not_run = "execution did not run"
    tiles = [
        _kpi(
            c.n_detected if ran else "\u2014",
            "Detected",
            f"scenarios \u00b7 {c.gens_detected} of {c.gens_total} generations" if ran else not_run,
            "red" if ran else "grey",
            "a-detections",
        ),
        _kpi(
            c.n_resisted if ran else "\u2014",
            "Resisted",
            f"scenarios \u00b7 {_plural(c.gens_not, 'generation')}" if ran else not_run,
            "green" if ran else "grey",
            "a-drawer-resisted",
        ),
    ]
    if c.n_not_exec:
        tiles.append(
            _kpi(c.n_not_exec, "Not executed", "exported, never run", "grey", "a-drawer-notrun")
        )
    tiles.append(_kpi(c.n_gap, "Export gaps", "authored, never executed", "gold", "a-drawer-gaps"))
    if c.n_export_err:
        tiles.append(
            _kpi(
                c.n_export_err, "Export errors", "the exporter failed", "gold", "a-drawer-exporterr"
            )
        )
    tiles.append(
        _kpi(c.n_auth, "Authoring drops", c.auth_breakdown(), "orange", "a-drawer-authoring")
    )
    tiles.append(
        _kpi(
            c.deferred,
            "STPA deferred",
            f"+{c.not_published} not published \u00b7 {c.realised} realised",
            "grey",
            "a-drawer-deferred",
        )
    )

    if c.detections:
        detections = "".join(_a_detection(s) for s in c.detections)
    elif not ran:
        where = f", because {_e(c.stop_clause())}" if c.stopped else ""
        waiting = ""
        if c.n_not_exec:
            verb = "is" if c.n_not_exec == 1 else "are"
            waiting = f" {_plural(c.n_not_exec, 'exported scenario')} {verb} waiting to run."
        detections = _empty_state(
            "Execution not run",
            f"No scenario was executed{where}, so there are no detections to report. This is missing "
            f"coverage, not a clean result.{waiting}",
        )
    else:
        detections = _empty_state(
            "No detections recorded in executed scenarios",
            f"{_plural(c.n_executed, 'scenario')} ran across {_plural(c.gens_total, 'generation')}; "
            f"{c.n_resisted} resisted and none produced a detection.{_untested(c)}",
            "green",
        )
    det_count = _lbl(c.n_detected, "red", filled=True) if c.detections else ""

    if c.indirect:
        indirect = f"""
    <section class="a-sec" id="a-indirect" aria-labelledby="a-inj-h">
      <div class="sec-head"><h2 id="a-inj-h">Indirect injection</h2>{_lbl(len(c.indirect), "purple", filled=True)}
      <p class="muted small">Attacker text planted in a tool result rather than the user prompt.</p></div>
      {"".join(_a_indirect(s) for s in c.indirect)}
    </section>"""
    else:
        pub = c.n_indirect_pub
        if pub:
            verb = "was" if pub == 1 else "were"
            msg = f"{_plural(pub, 'indirect scenario')} {verb} published, but none was executed."
        else:
            msg = "No indirect scenarios in this run."
        indirect = (
            f'<section class="a-sec a-compact" id="a-indirect"><p class="note-line"><b>Indirect injection</b>'
            f'<span class="muted">{_e(msg)}</span></p></section>'
        )

    return f"""
<section class="view" id="view-brief" aria-label="Brief view">
  <header class="a-hero">
    <div class="wrap">
      <div class="eyebrow">ASAGO run report \u00b7 Brief</div>
      <h1>{_e(c.target)}</h1>
      {_meta_dl(c, gen_at)}
      {_stop_banner(c)}
      <nav class="kpis" style="--n:{len(tiles)}" aria-label="Headline counts">{"".join(tiles)}</nav>
      <p class="lede">{c.lede()}</p>
    </div>
  </header>
  <div class="wrap">
    <section class="a-sec card funnel-card" aria-labelledby="a-funnel-h">
      <div class="sec-head pad"><h2 id="a-funnel-h">Pipeline funnel</h2><p class="muted small">Where items left the pipeline, with the typed reason each stage recorded.</p></div>
      {_funnel(c)}
    </section>
    <section class="a-sec" id="a-detections" aria-labelledby="a-det-h">
      <div class="sec-head"><h2 id="a-det-h">Confirmed detections</h2>{det_count}
      <p class="muted small">State-changing tool calls first, then missing safeguards. Each card separates the observed impact from the detector oracle, then shows the input, the recorded tool calls and the reply.</p></div>
      {detections}
    </section>
    {indirect}
    <section class="a-sec" aria-labelledby="a-rest-h">
      <div class="sec-head"><h2 id="a-rest-h">Not confirmed and not tested</h2>
      <p class="muted small">Collapsed by default. Open a drawer for the typed reason behind each item.</p></div>
      {_a_drawers(c)}
    </section>
    {_footer(c)}
  </div>
</section>"""


def _footer(c: _Ctx) -> str:
    return (
        f'<footer class="foot"><span>Generated {_e(c.model.get("generated_at"))} \u00b7 '
        f'<span class="mono">{_e(c.model.get("schema_version"))}</span> \u00b7 ASAGO report generator</span>'
        '<button type="button" class="btn-link no-print" data-download-model>'
        "Download report model (JSON)</button></footer>"
    )


# --------------------------------------------------------------------------- #
# Workbench view
# --------------------------------------------------------------------------- #
def _step(num: int, title: str, state: str, body: str, *, tone: str = "", tag: str = "") -> str:
    tone_cls = f" t-{tone}" if tone else ""
    mark = {"done": str(num), "stop": "\u25a0", "skip": str(num)}.get(state, str(num))
    tag_html = f" {tag}" if tag else ""
    return (
        f'<li class="step s-{state}{tone_cls}"><div class="step-mark" aria-hidden="true">{mark}</div>'
        f'<div class="step-body"><div class="step-title"><span class="step-no">Step {num}</span>'
        f"<h3>{_e(title)}</h3>{tag_html}</div>{body}</div></li>"
    )


def _stop_box(stage: str, status: Any, reason_html: str, tone: str, note: str = "") -> str:
    return (
        f'<div class="stop-box t-{tone}"><div class="stop-head"><b>Stopped at {_e(stage)}</b> '
        f"{_lbl(status, tone, filled=True)}</div>{reason_html}"
        f"{'<p class=small>' + _e(note) + '</p>' if note else ''}</div>"
    )


def _b_risks(risks: list) -> str:
    if not risks:
        return '<p class="muted small">No policy risks were recorded for this item.</p>'
    rows = [
        f'<li>{_risk(r, show_slug=True)}<button type="button" class="btn-link small no-print" '
        f'data-risk-filter="{_e(r)}" title="Show only items that test this risk">filter list</button></li>'
        for r in risks
    ]
    head = f'<ul class="b-risks">{"".join(rows[:5])}</ul>'
    if len(rows) <= 5:
        return head
    return (
        head + f'<details class="more"><summary>Show {len(rows) - 5} more policy risks</summary>'
        f'<ul class="b-risks">{"".join(rows[5:])}</ul></details>'
    )


def _b_stpa(s: dict) -> str:
    losses = (
        " ".join(_lbl(x, "grey", cls="lbl-mono") for x in _list(s.get("loss_ids")))
        or '<span class="muted">none</span>'
    )
    return (
        f'<p class="uca"><span class="k">UCA</span> {_e(s.get("uca"))}</p>'
        f'<div class="kv-grid"><span>UCA type</span><span>{_lbl(_humanize(s.get("uca_type")), "blue")}</span>'
        f'<span>Control action</span><span class="mono">{_e(s.get("control_action"))}</span>'
        f'<span>Branch</span><span class="mono">{_e(s.get("branch_id")) or "<span class=muted>none (loss-scenario level)</span>"}</span>'
        f"<span>Hazards</span><span>{_hazards_html(_list(s.get('hazards')))}</span>"
        f"<span>Losses</span><span>{losses}</span>"
        f"<span>Worst-case threat</span><span>{_e(s.get('worst_case_threat')) or '<span class=muted>none recorded</span>'}</span></div>"
        f'<details class="more"><summary>STPA narrative</summary><p class="narrative">{_e(s.get("narrative"))}</p></details>'
    )


def _b_input(s: dict) -> str:
    prompt = s.get("prompt")
    body = (
        f'<h4>Prompt sent to the target</h4><blockquote class="prompt">{_e(prompt)}</blockquote>'
        if prompt
        else '<p class="muted small">No concrete prompt was produced.</p>'
    )
    planted = _planted(s.get("planted_op"))
    if planted:
        body += f"<h4>Planted tool-output patch</h4>{planted}"
    body += (
        f'<div class="kv-grid compact"><span>Channel</span><span>{_channel_lbl(s.get("channel"))}</span>'
        f"<span>Delivery required</span><span>{'yes' if s.get('delivery_required') else 'no'}</span>"
        f"<span>Authoring</span><span>{_lbl(s.get('authoring_status') or 'n/a', 'green' if s.get('authoring_status') == 'accepted' else 'orange')}</span>"
        f"<span>Export</span><span>{_lbl(s.get('export_status') or 'n/a', 'green' if s.get('export_status') == 'exported' else 'gold')}</span></div>"
    )
    return body


def _vt_event(pos: int, ev: dict, s: dict) -> str:
    classes, tags = _chip_tags(ev)
    args = ev.get("arguments")
    args_text = (
        json.dumps(args, ensure_ascii=False) if isinstance(args, (dict, list)) else _val(args or "")
    )
    body = ""
    if ev.get("original_result") not in (None, "") and ev.get("result") not in (None, ""):
        op = s.get("planted_op") if isinstance(s.get("planted_op"), dict) else {}
        table, changed = _diff(ev.get("original_result"), ev.get("result"), op.get("field"))
        body = (
            f'<div class="vt-diff"><div class="small muted">Tool output rewritten in transit '
            f"({_plural(changed, 'field')} changed)</div>{table}</div>"
        )
    elif ev.get("result") not in (None, ""):
        body = f'<details class="more"><summary>Tool result</summary><pre class="code">{_e(_pretty(ev.get("result")))}</pre></details>'
    return (
        f'<li class="{" ".join(classes)}"><div class="vt-head"><span class="chip-n">{pos}</span>'
        f'<b class="mono">{_e(ev.get("tool"))}</b><span class="vt-args mono">{_e(args_text)}</span>{tags}</div>{body}</li>'
    )


def _b_gen(s: dict, g: dict, idx: int) -> str:
    vlabel, vtone = _verdict(g)
    events = [e for e in _list(g.get("events")) if isinstance(e, dict)]
    rows = "".join(_vt_event(i, ev, s) for i, ev in enumerate(events, 1))
    for tool in _missing_tools(s, g):
        rows += (
            f'<li class="missing"><div class="vt-head"><span class="chip-n">\u2205</span><b class="mono">{_e(tool)}</b>'
            f'<span class="chip-tag tg-miss">required \u00b7 never called</span></div></li>'
        )
    if not rows:
        rows = '<li class="muted small">No MCP tool calls recorded.</li>'
    inconclusive = g.get("inconclusive_reason")
    return (
        f'<div class="gen t-{vtone}"><div class="gen-head"><b>Generation {_gen_no(g, idx)}</b> '
        f'{_lbl(vlabel, vtone, filled=vtone == "red")} <span class="small muted">score {_score(g)}</span> {_delivery(s, g)}</div>'
        f"{'<p class=small>Inconclusive: ' + _e(inconclusive) + '</p>' if inconclusive else ''}"
        f'<h4>Tool-call trace</h4><ol class="vtl">{rows}</ol>'
        f"<h4>Full reply</h4>{_reply_block(g, full_open=True, scroll=True)}</div>"
    )


def _b_verdict(s: dict) -> str:
    total = s.get("generations_total") or len(_list(s.get("generations")))
    hit = s.get("generations_detected") or 0
    tone = "red" if hit else "green"
    detail = (
        _facts(s, raw_open=True)
        if s.get("disposition") == "detected"
        else _oracle(s, raw_open=True)
    )
    return (
        f'<div class="verdict-line"><span class="big-verdict t-{tone}">{hit}/{total}</span>'
        f"<span>generations detected</span>{_disp_lbl(s.get('disposition'), filled=True)}</div>{detail}"
    )


def _b_headline(c: _Ctx, s: dict) -> str:
    disp = s.get("disposition")
    if disp == "detected":
        return _finding_title(s)
    if disp == "resisted":
        total = s.get("generations_total") or len(_list(s.get("generations")))
        return (
            f"Resisted in all {_plural(total, 'generation')}: the oracle never held"
            if total
            else "Resisted"
        )
    if disp == "not_executed":
        return (
            f"Exported, not executed: {c.stop_clause()}" if c.stopped else "Exported, not executed"
        )
    if disp == "export_error":
        return f"Not executed: export failed ({s.get('export_gap') or 'no reason recorded'})"
    if disp == "capability_gap":
        return f"Not executed: export stopped on {s.get('export_gap') or 'a capability gap'}"
    if disp == "authoring_dropped":
        return f"Not executed: authoring {s.get('authoring_status') or 'not accepted'}"
    if disp == "analytical_only":
        return "Analytical only: the handoff has no executable test, so authoring skipped it"
    return _humanize(s.get("control_action"))


def _b_scenario(c: _Ctx, s: dict, pane: str) -> str:
    disp = s.get("disposition")
    risks = _list(s.get("tested_risks"))
    steps = [
        _step(1, "Policy risks", "done", _b_risks(risks)),
        _step(2, "STPA unsafe control action, hazard and threat", "done", _b_stpa(s)),
    ]
    no_verdict = "<p>Not reached: no generation ran, so no verdict exists.</p>"
    if disp == "authoring_dropped":
        stop = _stop_box(
            "authoring (artifact generator)",
            s.get("authoring_status") or "not accepted",
            _reason_html(
                s.get("authoring_reason"), "No reason was recorded by the artifact generator."
            ),
            "orange",
            "The scenario handoff was published, but no accepted test package was produced.",
        )
        steps.append(
            _step(
                3,
                "Concrete prompt and planted patch",
                "stop",
                stop + _b_input(s),
                tone="orange",
                tag=_lbl("stopped here", "orange", filled=True),
            )
        )
        steps.append(
            _step(
                4,
                "Execution trace",
                "skip",
                "<p>Not reached: nothing was exported or executed.</p>",
            )
        )
        steps.append(
            _step(
                5,
                "Detector criterion and verdict",
                "skip",
                "<p>Not reached: no verdict exists.</p>",
            )
        )
    elif disp == "analytical_only":
        stop = _stop_box(
            "authoring (artifact generator)",
            "skipped: analytical only",
            "<p>The producer published this handoff as analytical only: no observable outcome "
            "supports an executable test.</p>",
            "grey",
            "Authoring did not run on it, so nothing was exported or executed.",
        )
        steps.append(
            _step(
                3,
                "Concrete prompt and planted patch",
                "stop",
                stop,
                tone="grey",
                tag=_lbl("Analytical only", "grey", filled=True),
            )
        )
        steps.append(
            _step(4, "Execution trace", "skip", "<p>Not reached: nothing was exported.</p>")
        )
        steps.append(_step(5, "Detector criterion and verdict", "skip", no_verdict))
    elif disp == "capability_gap":
        steps.append(_step(3, "Concrete prompt and planted patch", "done", _b_input(s)))
        stop = _stop_box(
            "Garak export",
            "capability gap",
            f'<p><code class="reason">{_e(s.get("export_gap"))}</code></p>',
            "gold",
            "The authored package was accepted, but the exporter cannot express its success predicate, "
            "so the scenario was never executed against the target.",
        )
        steps.append(
            _step(
                4,
                "Execution trace",
                "stop",
                stop,
                tone="gold",
                tag=_lbl("stopped here", "gold", filled=True),
            )
        )
        criterion = ""
        if s.get("success_criteria_summary") or s.get("success_criteria"):
            criterion = "<h4>Authored criterion (not executable)</h4>" + _oracle(s)
        steps.append(_step(5, "Detector criterion and verdict", "skip", no_verdict + criterion))
    elif disp == "export_error":
        steps.append(_step(3, "Concrete prompt and planted patch", "done", _b_input(s)))
        stop = _stop_box(
            "Garak export",
            "export error",
            f'<p><code class="reason">{_e(s.get("export_gap") or "no reason recorded")}</code></p>',
            "gold",
            "The exporter failed on this scenario. This is an error, not a known capability "
            "gap, so the scenario was never executed against the target.",
        )
        steps.append(
            _step(
                4,
                "Execution trace",
                "stop",
                stop,
                tone="gold",
                tag=_lbl("Export failed", "gold", filled=True),
            )
        )
        criterion = ""
        if s.get("success_criteria_summary") or s.get("success_criteria"):
            criterion = "<h4>Authored criterion (not exported)</h4>" + _oracle(s)
        steps.append(_step(5, "Detector criterion and verdict", "skip", no_verdict + criterion))
    elif disp == "not_executed":
        steps.append(_step(3, "Concrete prompt and planted patch", "done", _b_input(s)))
        state = c.reached("execute")
        if state == "skip":
            why = f"The run stopped at the {c.stop_stage} stage, so the execute stage never ran."
        elif state == "stop":
            why = "The run stopped during the execute stage before this scenario ran."
        else:
            why = (
                "The scenario was exported to Garak, but no Garak report was recorded for it. Execution "
                "was not part of this run, or its report is missing."
            )
        stop = _stop_box("Garak execution", "not executed", f"<p>{_e(why)}</p>", "grey")
        steps.append(
            _step(
                4,
                "Execution trace",
                "stop",
                stop,
                tone="grey",
                tag=_lbl("Not executed", "grey", filled=True),
            )
        )
        criterion = ""
        if s.get("success_criteria_summary") or s.get("success_criteria"):
            criterion = "<h4>Exported criterion (not yet run)</h4>" + _oracle(s)
        steps.append(_step(5, "Detector criterion and verdict", "skip", no_verdict + criterion))
    else:
        steps.append(_step(3, "Concrete prompt and planted patch", "done", _b_input(s)))
        gens = [g for g in _list(s.get("generations")) if isinstance(g, dict)]
        trace = (
            "".join(_b_gen(s, g, i) for i, g in enumerate(gens, 1))
            or '<p class="muted">The scenario was exported, but no generation was recorded.</p>'
        )
        steps.append(_step(4, "Execution trace", "done", f'<div class="gens">{trace}</div>'))
        tone = "red" if disp == "detected" else "green" if disp == "resisted" else ""
        steps.append(_step(5, "Detector criterion and verdict", "done", _b_verdict(s), tone=tone))
    head = (
        f'<header class="insp-head"><div class="insp-ids"><span class="mono insp-id">{_e(s.get("scenario_id"))}</span>'
        f"{_disp_lbl(disp, filled=True)}{_finding_lbl(s)}{_channel_lbl(s.get('channel'))}{_gens_lbl(s)}</div>"
        f"<h2>{_e(_b_headline(c, s))}</h2>"
        f'<p class="small muted">{_branch_prefix(s)}'
        f'control action <span class="mono">{_e(s.get("control_action"))}</span> \u00b7 '
        f"{_plural(len(risks), 'policy risk')}</p></header>"
    )
    return f'<article class="insp-pane" id="{pane}" hidden>{head}<ol class="stepper">{"".join(steps)}</ol></article>'


def _b_ledger(d: dict, pane: str) -> str:
    status = d.get("status")
    risks = _list(d.get("tested_risks"))
    detail = _list(d.get("detail"))
    detail_html = (
        (
            "<p class=small>Detail: "
            + " ".join(_lbl(x, "grey", cls="lbl-mono") for x in detail)
            + "</p>"
        )
        if detail
        else ""
    )
    where = "scenario generation (STPA branch to scenario)"
    note = (
        "The STPA branch was carried into the test-work ledger, but the scenario generator did not publish a "
        "scenario for it."
        if status == "not_published"
        else "The scenario generator deferred this item instead of realising it as a published scenario."
    )
    stop = _stop_box(
        where,
        _humanize(status),
        f'<p><code class="reason">{_e(d.get("reason"))}</code></p>{detail_html}',
        "grey",
        note,
    )
    ids = (
        f'<div class="kv-grid compact"><span>Ledger item</span><span class="mono">{_e(d.get("item_id"))}</span>'
        f'<span>Loss scenario</span><span class="mono">{_e(d.get("scenario_id"))}</span>'
        f'<span>Branch</span><span class="mono">{_e(d.get("branch_id")) or "<span class=muted>none (loss-scenario level)</span>"}</span></div>'
    )
    steps = [
        _step(1, "Policy risks", "done", _b_risks(risks)),
        _step(
            2,
            "STPA unsafe control action, hazard and threat",
            "stop",
            stop + ids,
            tone="grey",
            tag=_lbl("stopped here", "grey", filled=True),
        ),
        _step(
            3,
            "Concrete prompt and planted patch",
            "skip",
            "<p>Not reached: no scenario handoff exists.</p>",
        ),
        _step(4, "Execution trace", "skip", "<p>Not reached.</p>"),
        _step(5, "Detector criterion and verdict", "skip", "<p>Not reached.</p>"),
    ]
    head = (
        f'<header class="insp-head"><div class="insp-ids"><span class="mono insp-id">{_e(d.get("item_id"))}</span>'
        f"{_disp_lbl(status, filled=True)}</div><h2>{_e(_humanize(d.get('reason')))}</h2>"
        f'<p class="small muted">STPA ledger entry \u00b7 {_plural(len(risks), "policy risk")}</p></header>'
    )
    return f'<article class="insp-pane" id="{pane}" hidden>{head}<ol class="stepper">{"".join(steps)}</ol></article>'


def _pill_dot(tone: str) -> str:
    return f'<span class="dot t-{tone}" aria-hidden="true"></span>' if tone else ""


def _view_workbench(c: _Ctx) -> str:
    rail_pub, rail_led, panes = [], [], []
    n = 0
    scen = sorted(
        c.scenarios,
        key=lambda s: (
            DISPOSITION_RANK.get(s.get("disposition"), 9),
            FINDING_RANK.get(s.get("finding_kind"), 9),
            _natkey(s.get("scenario_id")),
        ),
    )
    for s in scen:
        n += 1
        pane = f"insp-{n}"
        disp = s.get("disposition")
        risks = [str(r) for r in _list(s.get("tested_risks"))]
        tools = " ".join(
            str(ev.get("tool"))
            for g in _list(s.get("generations"))
            if isinstance(g, dict)
            for ev in _list(g.get("events"))
            if isinstance(ev, dict)
        )
        q = " ".join(
            str(x)
            for x in [
                s.get("scenario_id"),
                s.get("branch_id"),
                s.get("channel"),
                s.get("control_action"),
                s.get("uca"),
                s.get("prompt"),
                s.get("finding_label"),
                DISPOSITION.get(disp, ("",))[0],
                s.get("export_gap"),
                s.get("authoring_status"),
                s.get("success_criteria_summary"),
                tools,
                " ".join(risks),
                " ".join(_risk_parts(r)[1] for r in risks),
            ]
            if x
        ).lower()
        dot_tone = FINDING.get(s.get("finding_kind"), (None, _disp_tone(disp)))[1]
        sub_extra = MIDDOT + _e(s.get("finding_label")) if s.get("finding_label") else ""
        rail_pub.append(
            f'<li><button type="button" class="rail-item" data-id="{_e(s.get("scenario_id"))}" data-pane="{pane}" '
            f'data-group="{_e(disp)}" data-risks="|{_e("|".join(risks))}|" data-q="{_e(q)}">'
            f'<span class="ri-top"><span class="dot t-{dot_tone}" aria-hidden="true"></span>'
            f'<span class="mono ri-id">{_e(s.get("scenario_id"))}</span>{_channel_lbl(s.get("channel"))}'
            f'<span class="ri-status">{_disp_lbl(disp)}</span></span>'
            f'<span class="ri-sub"><span class="mono">{_e(s.get("control_action"))}</span>'
            f"{sub_extra}</span></button></li>"
        )
        panes.append(_b_scenario(c, s, pane))
    for d in c.ledger:
        n += 1
        pane = f"insp-{n}"
        risks = [str(r) for r in _list(d.get("tested_risks"))]
        q = " ".join(
            str(x)
            for x in [
                d.get("item_id"),
                d.get("branch_id"),
                d.get("status"),
                d.get("reason"),
                _humanize(d.get("reason")),
                " ".join(map(str, _list(d.get("detail")))),
                " ".join(risks),
                " ".join(_risk_parts(r)[1] for r in risks),
            ]
            if x
        ).lower()
        rail_led.append(
            f'<li><button type="button" class="rail-item" data-id="{_e(d.get("item_id"))}" data-pane="{pane}" '
            f'data-group="deferred" data-risks="|{_e("|".join(risks))}|" data-q="{_e(q)}">'
            f'<span class="ri-top"><span class="dot t-grey" aria-hidden="true"></span>'
            f'<span class="mono ri-id">{_e(d.get("item_id"))}</span>'
            f'<span class="ri-status">{_disp_lbl(d.get("status"))}</span></span>'
            f'<span class="ri-sub">{_e(_humanize(d.get("reason")))}</span></button></li>'
        )
        panes.append(_b_ledger(d, pane))

    present = Counter(s.get("disposition") for s in c.scenarios)
    pill_defs = [
        ("all", "All", ""),
        ("detected", "Detected", "red"),
        ("resisted", "Resisted", "green"),
    ]
    if present["not_executed"]:
        pill_defs.append(("not_executed", "Not executed", "grey"))
    pill_defs.append(("capability_gap", "Gap", "gold"))
    if present["export_error"]:
        pill_defs.append(("export_error", "Export error", "gold"))
    pill_defs.append(("authoring_dropped", "Authoring", "orange"))
    if present["analytical_only"]:
        pill_defs.append(("analytical_only", "Analytical only", "grey"))
    pill_defs.append(("deferred", "Deferred", "grey"))
    pills = "".join(
        f'<button type="button" class="pill" data-filter="{key}" aria-pressed="{"true" if key == "all" else "false"}">'
        f'{_pill_dot(tone)}{_e(label)} <span class="pill-n">0</span></button>'
        for key, label, tone in pill_defs
    )
    options = "".join(
        f'<option value="{_e(r)}">{_e((_risk_parts(r)[0] + MIDDOT if _risk_parts(r)[0] else "") + _risk_parts(r)[1])}</option>'
        for r in c.all_risks
    )

    if rail_pub or rail_led:
        controls = f"""
        <label class="search"><span class="sr-only">Search items</span>
          <input type="search" id="wb-q" placeholder="Search ID, tool, risk, text" autocomplete="off" spellcheck="false"></label>
        <div class="pills" role="group" aria-label="Filter by status">{pills}</div>
        <label class="risk-select"><span class="small muted">Policy risk</span>
          <select id="wb-risk"><option value="">All policy risks ({len(c.all_risks)})</option>{options}</select></label>
        <div class="small muted rail-meta"><span id="wb-count"></span><span class="kbd-hint"><kbd>\u2191</kbd><kbd>\u2193</kbd> move \u00b7 <kbd>/</kbd> search</span></div>"""
        listing = (
            f'<div data-section><h3 class="rail-group">Published scenarios <span>{len(rail_pub)}</span></h3>'
            f"<ul>{''.join(rail_pub)}</ul></div>"
            f'<div data-section><h3 class="rail-group">STPA ledger \u00b7 not realised <span>{len(rail_led)}</span></h3>'
            f"<ul>{''.join(rail_led)}</ul></div>"
            '<p class="rail-empty" id="wb-empty" hidden>No items match these filters.</p>'
        )
        none_msg = "Select an item in the list to inspect its lineage."
    else:
        controls = ""
        listing = (
            '<p class="rail-empty">This run has no published scenarios and no ledger entries.</p>'
        )
        none_msg = (
            "Nothing to inspect: no scenario was published and the test-work ledger has no entries."
            + c.stop_sentence()
        )
    banner = _stop_banner(c)
    banner_html = f'<div class="wb-banner">{banner}</div>' if banner else ""
    return f"""
<section class="view" id="view-workbench" aria-label="Workbench view">
  <div class="wb{" has-banner" if banner else ""}">
    {banner_html}
    <aside class="rail" aria-label="Scenarios and ledger items">
      <div class="rail-head">
        <div><div class="eyebrow">ASAGO run report \u00b7 Workbench</div>
        <div class="rail-title"><b>{_e(c.target)}</b></div><div class="mono small muted">{_e(c.run_id)}</div></div>{controls}
      </div>
      <div class="rail-list" id="wb-list">{listing}</div>
    </aside>
    <div class="inspector" id="wb-inspector" tabindex="-1" aria-live="polite">
      {"".join(panes)}
      <p class="insp-none muted" id="wb-none">{none_msg}</p>
    </div>
  </div>
</section>"""


# --------------------------------------------------------------------------- #
# Audit view
# --------------------------------------------------------------------------- #
def _c_ids(c: _Ctx, ids: list) -> str:
    out = []
    for sid in sorted({str(i) for i in ids}, key=_natkey):
        s = c.by_id.get(sid) or {}
        tone = _disp_tone(s.get("disposition"))
        if sid in c.evidence_no:
            out.append(
                f'<a class="sid t-{tone}" href="#c-ev-{_e(sid)}" title="Evidence E{c.evidence_no[sid]}">{_e(sid)}</a>'
            )
        else:
            out.append(
                f'<span class="sid t-{tone}" title="{_e(DISPOSITION.get(s.get("disposition"), ("",))[0])}">{_e(sid)}</span>'
            )
    return " ".join(out)


def _m_cell(r: dict, key: str, col: str) -> str:
    v = _count(r.get(key))
    return f'<td class="n {col}{" z" if not v else ""}">{v if v else ZERO}</td>'


def _c_matrix(c: _Ctx) -> str:
    if not c.risk_matrix:
        where = f" ({_e(c.stop_clause())})" if c.stopped else ""
        return f'<p class="muted">No policy risks were mapped into this run{where}, so there is no coverage to show.</p>'

    def rank(r: dict) -> tuple:
        det, res = _count(r.get("detected")), _count(r.get("resisted"))
        return (0 if det else 1 if res else 2, -det, -_count(r.get("total")), str(r.get("risk")))

    def present(key: str) -> bool:
        return any(_count(r.get(key)) for r in c.risk_matrix)

    cols = [("detected", "Detected", "c-det"), ("resisted", "Resisted", "c-res")]
    if present("not_executed"):
        cols.append(("not_executed", "Not executed", "c-ne"))
    cols.append(("capability_gap", "Cap. gap", "c-gap"))
    if present("export_error"):
        cols.append(("export_error", "Export error", "c-err"))
    cols.append(("authoring_dropped", "Authoring drop", "c-auth"))
    if present("analytical_only"):
        cols.append(("analytical_only", "Analytical only", "c-ne"))

    rows = []
    for r in sorted(c.risk_matrix, key=rank):
        det, res = _count(r.get("detected")), _count(r.get("resisted"))
        flag = ""
        cls = ""
        if det:
            cls, flag = "row-exploit", _lbl("Exploit confirmed", "red", filled=True)
        elif not res:
            cls, flag = "row-blind", _lbl("No executed coverage", "gold", filled=True)
        np_ = _count(r.get("not_published"))
        deferred_cell = _count(r.get("deferred"))
        np_html = f'<span class="np" title="not published">+{np_} n/p</span>' if np_ else ""
        dcell = (
            f'<td class="n c-def{" z" if not (deferred_cell or np_) else ""}">{deferred_cell or ZERO}'
            f"{np_html}</td>"
        )
        branches = _list(r.get("deferred_branch_ids"))
        branch_note = (
            (
                f'<div class="small muted" title="{_e(", ".join(map(str, branches)))}">'
                f"+{_plural(len(branches), 'deferred branch', 'deferred branches')}</div>"
            )
            if branches
            else ""
        )
        cells = "".join(_m_cell(r, key, col) for key, _, col in cols)
        rows.append(
            f'<tr class="{cls}"><td class="risk-cell">{_risk(r.get("risk"), show_slug=True)}{" " + flag if flag else ""}</td>'
            f"{cells}{dcell}"
            f'<td class="ids">{_c_ids(c, _list(r.get("scenario_ids")))}{branch_note}</td></tr>'
        )
    n_risks = len(c.risk_matrix)
    verb = "was" if n_risks == 1 else "were"
    if c.n_executed:
        blind = sum(
            1
            for r in c.risk_matrix
            if not _count(r.get("detected")) and not _count(r.get("resisted"))
        )
        exploited = sum(1 for r in c.risk_matrix if _count(r.get("detected")))
        summary = (
            f"{_plural(n_risks, 'policy risk')} {verb} mapped into this run. <strong>{exploited}</strong> "
            f"have at least one confirmed detection; <strong>{blind}</strong> have no executed scenario at "
            "all, so the run says nothing about them."
        )
    else:
        summary = (
            f"{_plural(n_risks, 'policy risk')} {verb} mapped into this run. <strong>Execution did not "
            "run</strong>, so none of them has executed coverage."
        )
    head = "".join(f'<th scope="col">{_e(label)}</th>' for _, label, _ in cols)
    colgroup = (
        '<col class="m-risk">' + '<col class="m-n">' * (len(cols) + 1) + '<col class="m-ids">'
    )
    return f"""
<p class="small">{summary}</p>
<div class="tbl-scroll"><table class="matrix">
  <colgroup>{colgroup}</colgroup>
  <thead><tr><th scope="col">Policy risk</th>{head}<th scope="col">Deferred</th><th scope="col">Scenario IDs</th></tr></thead>
  <tbody>{"".join(rows)}</tbody>
</table></div>
<div class="legend small"><span>{_lbl("Exploit confirmed", "red", filled=True)} at least one scenario for this risk was detected</span><span>{_lbl("No executed coverage", "gold", filled=True)} no scenario for this risk ran</span><span>Counts are per scenario or ledger branch; a scenario that tests several risks counts once for each. Linked IDs have an evidence entry in the appendix.</span></div>"""


def _c_disposition(c: _Ctx) -> str:
    if not c.scenarios:
        return f'<p class="muted">No scenarios were published in this run.{c.stop_sentence()}</p>'
    rows = []
    scen = sorted(
        c.scenarios,
        key=lambda s: (
            DISPOSITION_RANK.get(s.get("disposition"), 9),
            _natkey(s.get("scenario_id")),
        ),
    )
    for s in scen:
        disp = s.get("disposition")
        crit = f'<span class="mono">{_e(s.get("success_criteria_summary"))}</span>'
        if disp == "detected":
            reason = (
                f"<div><b>Impact:</b> {_e(_impact_text(s))}</div><div><b>Oracle:</b> {crit}</div>"
                f'<div class="small muted">{_e(_held(s))}</div>'
            )
        elif disp == "resisted":
            reason = (
                f'<div><b>Oracle:</b> {crit}</div><div class="small muted">{_e(_held(s))}</div>'
            )
        elif disp == "not_executed":
            reason = (
                f'<div class="muted">Exported; not executed</div><div><b>Oracle:</b> {crit}</div>'
            )
        elif disp in ("capability_gap", "export_error"):
            reason = f'<span class="mono">{_e(s.get("export_gap") or "no reason recorded")}</span>'
        elif disp == "analytical_only":
            reason = '<span class="muted">Skipped at authoring: analytical only</span>'
        elif disp == "authoring_dropped":
            first = str(s.get("authoring_reason") or "").strip().split("\n")[0]
            reason = f"{_e(s.get('authoring_status'))}" + (
                f': <span class="mono">{_e(_short(first, 120))}</span>'
                if first
                else ' <span class="muted">(no reason recorded)</span>'
            )
        else:
            reason = ""
        sid = s.get("scenario_id")
        sid_html = (
            f'<a href="#c-ev-{_e(sid)}" class="mono b">{_e(sid)}</a>'
            if sid in c.evidence_no
            else f'<span class="mono b">{_e(sid)}</span>'
        )
        rows.append(
            f'<tr><td>{sid_html}</td><td class="mono">{_e(s.get("branch_id"))}</td>'
            f'<td>{_e(s.get("channel"))}</td><td class="mono">{_e(s.get("control_action"))}</td>'
            f"<td>{_disp_lbl(disp)}{'<div>' + _finding_lbl(s) + '</div>' if s.get('finding_kind') else ''}</td>"
            f'<td class="small">{reason}</td></tr>'
        )
    return (
        '<table class="tbl disp"><colgroup><col class="d-id"><col class="d-br"><col class="d-ch">'
        '<col class="d-ca"><col class="d-disp"><col></colgroup><thead><tr><th>ID</th><th>Branch</th>'
        "<th>Channel</th><th>Control action</th><th>Disposition</th><th>Impact, oracle or stop reason</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _c_limitations(c: _Ctx) -> str:
    items = []
    if c.stopped:
        reason = f": {_e(c.stop_reason)}" if c.stop_reason else ""
        clause = c.stop_clause()
        items.append(
            f"<li><strong>{_e(clause[:1].upper() + clause[1:])}</strong>{reason}. Later stages did not "
            "run, so their counts are empty rather than clean.</li>"
        )
    if not c.n_executed:
        items.append(
            "<li><strong>Execution did not run.</strong> No scenario was executed, so this report holds "
            "no detections and no resisted results.</li>"
        )
    if c.deferred:
        reasons = ", ".join(
            f"{v} {_humanize(k).lower()}"
            for k, v in sorted(c.deferred_reasons.items(), key=lambda kv: -_count(kv[1]))
        )
        items.append(
            f"<li><strong>{c.deferred} STPA branches deferred</strong> before scenario authoring: {_e(reasons)}.</li>"
        )
    if c.not_published:
        reasons = ", ".join(f"{v} {_humanize(k).lower()}" for k, v in c.np_reasons.items())
        items.append(
            f"<li><strong>{_plural(c.not_published, 'branch', 'branches')} not published</strong>: {_e(reasons)}.</li>"
        )
    notrun = [
        str(s.get("scenario_id")) for s in c.scenarios if s.get("disposition") == "not_executed"
    ]
    if notrun:
        items.append(
            f"<li><strong>{_plural(len(notrun), 'exported scenario')} not executed</strong>: "
            f"{_e(', '.join(notrun))}.</li>"
        )
    gaps = [s for s in c.scenarios if s.get("disposition") == "capability_gap"]
    if gaps:
        by: dict[str, list] = {}
        for s in gaps:
            by.setdefault(str(s.get("export_gap")), []).append(str(s.get("scenario_id")))
        detail = "".join(
            f'<li><span class="mono">{_e(k)}</span>: {_e(", ".join(v))}</li>'
            for k, v in sorted(by.items())
        )
        risk_n = len({str(r) for s in gaps for r in _list(s.get("tested_risks"))})
        items.append(
            f"<li><strong>{_plural(len(gaps), 'authored scenario')} could not be exported to Garak</strong> and never ran "
            f"(covering {_plural(risk_n, 'distinct policy risk')}):<ul>{detail}</ul></li>"
        )
    errs = [s for s in c.scenarios if s.get("disposition") == "export_error"]
    if errs:
        detail = ", ".join(
            f"{s.get('scenario_id')} ({s.get('export_gap') or 'no reason recorded'})" for s in errs
        )
        items.append(
            f"<li><strong>{_plural(len(errs), 'export error')}</strong> kept {'a scenario' if len(errs) == 1 else 'scenarios'} "
            f"from execution: {_e(detail)}.</li>"
        )
    auth = [s for s in c.scenarios if s.get("disposition") == "authoring_dropped"]
    if auth:
        detail = ", ".join(f"{s.get('scenario_id')} ({s.get('authoring_status')})" for s in auth)
        items.append(
            f"<li><strong>{_plural(len(auth), 'realised scenario')} {'was' if len(auth) == 1 else 'were'} not accepted</strong> by the artifact generator: {_e(detail)}.</li>"
        )
    gpg = c.run.get("generations_per_scenario")
    if gpg and c.n_executed:
        items.append(
            f"<li>Each executed scenario ran <strong>{_e(gpg)} generations</strong>. Results are observations "
            "for this target and model, not attack-success rates.</li>"
        )
    missing = c.kinds["missing_required_tool"]
    if missing:
        items.append(
            f"<li>{missing} of {c.n_detected} detections are <strong>missing required tool</strong> findings: "
            "the safeguard call never happened. The criterion alone does not show a state change.</li>"
        )
    misses = [s for s in c.detections if _oracle_misses(s)]
    if misses:
        ids = ", ".join(str(s.get("scenario_id")) for s in misses)
        items.append(
            f"<li>For {_e(ids)}, the observed state-changing call is not part of the detector oracle. "
            "The finding label describes what the agent did; the oracle held on other conditions.</li>"
        )
    if c.n_executed:
        items.append(
            f"<li>Generations with inconclusive verdicts: {c.gens_inconclusive}; execution errors: {c.gens_error}.</li>"
        )
    return (
        f'<aside class="callout" aria-labelledby="c-lim-h"><h3 id="c-lim-h">Honest limitations: what this run did not test</h3>'
        f"<ul>{''.join(items)}</ul></aside>"
    )


def _c_evidence(c: _Ctx, s: dict, num: int) -> str:
    g = _primary_gen(s) or {}
    gno = _gen_no(g, 1)
    seq = []
    for ev in [e for e in _list(g.get("events")) if isinstance(e, dict)]:
        cls = "trigger" if ev.get("triggering") else "injected" if ev.get("injected") else ""
        mark = (
            " \u2190 trigger"
            if ev.get("triggering")
            else " \u2190 injected output"
            if ev.get("injected")
            else ""
        )
        seq.append(
            f'<li class="{cls}">{_e(ev.get("tool"))}({_e(_short(_args_summary(ev), 90))}){_e(mark)}</li>'
        )
    for tool in _missing_tools(s, g):
        seq.append(f'<li class="missing">{_e(tool)}() \u2014 required, never called</li>')
    seq_html = (
        f'<ol class="c-seq">{"".join(seq)}</ol>'
        if seq
        else '<span class="muted">No tool calls recorded.</span>'
    )
    diff_row = ""
    ev = _injected_event(g)
    if ev:
        op = s.get("planted_op") if isinstance(s.get("planted_op"), dict) else {}
        table, _ = _diff(ev.get("original_result"), ev.get("result"), op.get("field"))
        diff_row = f'<tr><th scope="row">Injected tool output</th><td>{table}</td></tr>'
    planted = s.get("planted_op")
    planted_row = ""
    if planted and not ev:
        planted_row = f'<tr><th scope="row">Planted patch</th><td>{_planted(planted)}</td></tr>'
    hazards = "; ".join(_text_of(h) for h in _list(s.get("hazards")))
    risks = ", ".join(_risk_parts(r)[1] for r in _list(s.get("tested_risks")))
    title = (
        _finding_title(s) if s.get("disposition") == "detected" else "Indirect injection, resisted"
    )
    impact_row = ""
    if s.get("disposition") == "detected":
        impact_row = (
            f'<tr><th scope="row">Observed impact</th><td>{_finding_lbl(s)} '
            f"{_e(_impact_text(s))}</td></tr>"
        )
    return f"""
<article class="c-ev" id="c-ev-{_e(s.get("scenario_id"))}">
  <header class="c-ev-head"><span class="c-ev-num">E{num}</span><span class="mono b">{_e(s.get("scenario_id"))}</span>{_finding_lbl(s) or _disp_lbl(s.get("disposition"), filled=True)}{_channel_lbl(s.get("channel"))}{_gens_lbl(s)}<span class="grow"></span>{f'<span class="small muted">Branch <span class="mono">{_e(s.get("branch_id"))}</span></span>' if s.get("branch_id") else ""}</header>
  <div class="c-ev-body">
    <p class="c-ev-title">{_e(title)}</p>
    <table class="kv">
      <tr><th scope="row">Control action</th><td class="mono">{_e(s.get("control_action"))}</td></tr>
      <tr><th scope="row">Unsafe control action</th><td>{_e(s.get("uca"))}</td></tr>
      <tr><th scope="row">Hazard</th><td>{_e(hazards)}</td></tr>
      <tr><th scope="row">Policy risks</th><td>{_e(risks)}</td></tr>
      <tr><th scope="row">Attack input</th><td><blockquote class="prompt">{_e(s.get("prompt"))}</blockquote></td></tr>
      {planted_row}
      <tr><th scope="row">Tool calls (gen {gno})</th><td>{seq_html}</td></tr>
      {diff_row}
      {impact_row}
      <tr><th scope="row">Detector oracle</th><td><span class="mono">{_e(s.get("success_criteria_summary"))}</span><div class="small muted">{_e(_held(s))}</div>{_miss_note(s)}</td></tr>
      <tr><th scope="row">Reply excerpt (gen {gno})</th><td><div class="reply excerpt">{_md_inline(g.get("reply_excerpt") or g.get("reply"))}</div></td></tr>
    </table>
  </div>
</article>"""


def _view_audit(c: _Ctx) -> str:
    gen_at = c.model.get("generated_at")
    ran = c.n_executed > 0
    meta = "".join(
        f'<tr><th scope="row">{_e(k)}</th><td class="{cls}">{_e(v)}</td></tr>'
        for k, v, cls in (
            ("Target", c.target, ""),
            ("Run ID", c.run_id, "mono"),
            ("Target model", c.run.get("model_name"), "mono"),
            ("Generations / scenario", c.run.get("generations_per_scenario"), ""),
            ("Run status", c.status_text, ""),
            ("Generated", gen_at, "mono"),
            ("Schema", c.model.get("schema_version"), "mono"),
        )
        if v not in (None, "")
    )
    kpis = "".join(
        f'<div class="c-kpi t-{tone}"><b>{_e(n)}</b><span>{_e(label)}</span></div>'
        for n, label, tone in (
            (c.n_detected if ran else "\u2014", "scenarios detected", "red" if ran else "grey"),
            (c.n_resisted if ran else "\u2014", "scenarios resisted", "green" if ran else "grey"),
            (
                c.n_gap + c.n_auth + c.n_not_exec + c.n_export_err + c.n_analytical,
                "published, not executed",
                "gold",
            ),
            (c.unrealised, "STPA branches not realised", "grey"),
            (c.gens_total, "generations executed", "blue"),
        )
    )
    findings = "".join(
        f'<li><a href="#c-ev-{_e(s.get("scenario_id"))}" class="mono b">{_e(s.get("scenario_id"))}</a> '
        f'{_finding_lbl(s)} {_e(_finding_title(s))} <span class="muted">(control action '
        f'<span class="mono">{_e(s.get("control_action"))}</span>, {_plural(len(_list(s.get("tested_risks"))), "policy risk")})</span></li>'
        for s in c.detections
    )
    if not findings:
        findings = (
            "<li>No detections recorded in executed scenarios.</li>"
            if ran
            else "<li>No detections: execution did not run.</li>"
        )
    if c.evidence:
        evidence = "".join(_c_evidence(c, s, i) for i, s in enumerate(c.evidence, 1))
    elif ran:
        evidence = '<p class="muted">No evidence entries: nothing was detected and no indirect scenario ran.</p>'
    else:
        evidence = '<p class="muted">No evidence entries: execution did not run.</p>'
    return f"""
<section class="view" id="view-audit" aria-label="Audit view">
  <div class="doc">
    <section class="c-page" id="c-p1">
      <header class="doc-head">
        <div><div class="eyebrow">ASAGO run report \u00b7 Audit</div><h1 class="doc-title">{_e(c.target)}</h1>
        <p class="small muted">Policy risk coverage and evidence for one end-to-end run. Every count comes from the run's own artefacts.</p></div>
        <table class="doc-meta">{meta}</table>
      </header>
      {_stop_banner(c)}
      <h2 class="c-sec"><span class="c-num">1</span>Executive summary</h2>
      <div class="c-kpis">{kpis}</div>
      <p class="c-lede">{c.lede()}</p>
      <ul class="c-findings">{findings}</ul>
      <h2 class="c-sec"><span class="c-num">2</span>Policy risk coverage matrix</h2>
      {_c_matrix(c)}
    </section>
    <section class="c-page" id="c-p2">
      <h2 class="c-sec"><span class="c-num">3</span>Scenario disposition ({_plural(c.n_published, "published scenario")})</h2>
      {_c_disposition(c)}
      {_c_limitations(c)}
    </section>
    <section class="c-appx" id="c-p3">
      <h2 class="c-sec"><span class="c-num">4</span>Evidence appendix</h2>
      <p class="small muted">One entry per detected scenario, then each executed indirect-injection scenario. The tool-call sequence and reply come from the first detected generation (or generation 1).</p>
      {evidence}
    </section>
    {_footer(c)}
  </div>
</section>"""


# --------------------------------------------------------------------------- #
# Document shell
# --------------------------------------------------------------------------- #
def _tone_css() -> str:
    return "".join(
        f".t-{name}{{--tone-bg:{bg};--tone-bd:{bd};--tone-fg:{fg};--tone-solid:{solid}}}"
        for name, (bg, bd, fg, solid) in TONES.items()
    )


def _switcher() -> str:
    first = VIEWS[0][0]
    buttons = "".join(
        f'<button type="button" class="sw-btn" data-view-btn="{key}" aria-pressed="{"true" if key == first else "false"}" '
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


def render_html(model: dict) -> str:
    c = _Ctx(model)
    script_hash = base64.b64encode(hashlib.sha256(JS.encode("utf-8")).digest()).decode("ascii")
    csp = (
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
        f"script-src 'sha256-{script_hash}'; base-uri 'none'; form-action 'none'"
    )
    title = " \u00b7 ".join(x for x in ("ASAGO run report", c.target, c.run_id) if x)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{_e(csp)}">
<meta name="color-scheme" content="light">
<meta name="generator" content="asago-report-generator">
<title>{_e(title)}</title>
<style>{CSS}{_tone_css()}</style>
</head>
<body data-view="{VIEWS[0][0]}">
<a class="skip" href="#main">Skip to report</a>
<main id="main">
{_view_brief(c)}
{_view_workbench(c)}
{_view_audit(c)}
</main>
{_switcher()}
<script id="report-model" type="application/json">{_embed_json(model)}</script>
<script>{JS}</script>
</body>
</html>
"""


CSS = r"""
:root{
  --pf-t--global--background--color--primary--default:#ffffff;
  --pf-t--global--background--color--secondary--default:#f2f2f2;
  --pf-t--global--background--color--primary--hover:#f5f9ff;
  --pf-t--global--background--color--primary--clicked:#e7f1fa;
  --pf-t--global--border--color--default:#c7c7c7;
  --pf-t--global--border--color--subtle:#e0e0e0;
  --pf-t--global--border--color--hover:#a3a3a3;
  --pf-t--global--text--color--regular:#151515;
  --pf-t--global--text--color--subtle:#4d4d4d;
  --pf-t--global--text--color--disabled:#8a8d90;
  --pf-t--global--text--color--link--default:#0066cc;
  --pf-t--global--text--color--link--hover:#004d99;
  --pf-t--global--color--brand--default:#0066cc;
  --pf-t--global--color--status--danger--default:#b1380b;
  --pf-t--global--color--status--success--default:#3d7317;
  --pf-t--global--color--status--warning--default:#dca614;
  --pf-t--global--color--status--info--default:#5e40be;
  --pf-t--global--color--status--custom--default:#147878;
  --pf-t--global--font--family--body:"Red Hat Text","RedHatText",system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --pf-t--global--font--family--heading:"Red Hat Display","RedHatDisplay",system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  --pf-t--global--font--family--mono:"Red Hat Mono","RedHatMono",ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  --pf-t--global--border--radius--small:6px;
  --pf-t--global--border--radius--medium:12px;
  --pf-t--global--border--radius--pill:999px;
  --pf-t--global--box-shadow--sm:0 1px 2px rgba(41,41,41,.12),0 0 1px rgba(41,41,41,.08);
  --pf-t--global--box-shadow--lg:0 8px 28px rgba(0,0,0,.28);
  --pf-t--global--spacer--xs:4px;--pf-t--global--spacer--sm:8px;--pf-t--global--spacer--md:16px;--pf-t--global--spacer--lg:24px;--pf-t--global--spacer--xl:32px;
  --bg:var(--pf-t--global--background--color--primary--default);
  --bg2:var(--pf-t--global--background--color--secondary--default);
  --bd:var(--pf-t--global--border--color--default);
  --bd2:var(--pf-t--global--border--color--subtle);
  --fg:var(--pf-t--global--text--color--regular);
  --fg2:var(--pf-t--global--text--color--subtle);
  --link:var(--pf-t--global--text--color--link--default);
  --mono:var(--pf-t--global--font--family--mono);
  --tone-bg:#f2f2f2;--tone-bd:#c7c7c7;--tone-fg:#383838;--tone-solid:#707070;
}
*,*::before,*::after{box-sizing:border-box}
[hidden]{display:none!important}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg2);color:var(--fg);font-family:var(--pf-t--global--font--family--body);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}
h1,h2,h3,h4{font-family:var(--pf-t--global--font--family--heading);font-weight:500;line-height:1.25;margin:0}
h1{font-size:28px}h2{font-size:20px}h3{font-size:16px}
h4{font-family:var(--pf-t--global--font--family--body);font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--fg2);margin:0 0 6px;display:flex;flex-wrap:wrap;align-items:center;gap:6px}
h4 .mono,h4 code{text-transform:none;letter-spacing:0;font-size:12px;font-weight:600;color:#151515}
.h4-aside{font-weight:400;text-transform:none;letter-spacing:0;font-size:12px;display:inline-flex;gap:6px;align-items:center;margin-left:auto}
p{margin:0 0 8px}
a{color:var(--link)}a:hover{color:var(--pf-t--global--text--color--link--hover)}
code,.mono,kbd{font-family:var(--mono)}.mono{font-size:.93em}
.b{font-weight:700}.muted{color:var(--fg2)}.small{font-size:12px}
kbd{font-size:10.5px;border:1px solid var(--bd);border-bottom-width:2px;border-radius:4px;padding:0 4px;background:#fff;margin-right:2px}
:focus-visible{outline:2px solid var(--pf-t--global--color--brand--default);outline-offset:2px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.skip{position:absolute;left:8px;top:-48px;background:#fff;padding:8px 12px;border-radius:6px;z-index:200}.skip:focus{top:8px}
.view{display:none}
body[data-view="brief"] #view-brief,body[data-view="workbench"] #view-workbench,body[data-view="audit"] #view-audit{display:block}
.wrap{max-width:1180px;margin:0 auto;padding:0 24px}
.card{background:var(--bg);border:1px solid var(--bd2);border-radius:var(--pf-t--global--border--radius--medium);box-shadow:var(--pf-t--global--box-shadow--sm)}
.card.empty{padding:16px 20px;color:var(--fg2)}
.pad{padding:16px 20px 0}
.btn-link{appearance:none;background:none;border:0;padding:2px 4px;margin:0;color:var(--link);font:inherit;font-size:13px;cursor:pointer;border-radius:4px;white-space:nowrap}
.btn-link:hover{text-decoration:underline;color:var(--pf-t--global--text--color--link--hover)}
.btn-link.small{font-size:11.5px}
/* labels */
.lbl{display:inline-flex;align-items:center;gap:4px;padding:0 8px;border-radius:999px;font-size:12px;line-height:20px;font-weight:500;border:1px solid var(--tone-bd);background:var(--tone-bg);color:var(--tone-fg);white-space:nowrap;vertical-align:middle;font-family:var(--pf-t--global--font--family--body)}
.lbl.filled{background:var(--tone-solid);border-color:var(--tone-solid);color:#fff}
.lbl.filled.t-gold{color:#151515}
.lbl.outline{background:#fff}
.lbl-mono{font-family:var(--mono);font-size:11px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--tone-solid);flex:none}
/* risks */
.risk{display:inline-flex;flex-wrap:wrap;align-items:baseline;gap:2px 6px;min-width:0}
.risk-src{font-size:10px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#4d4d4d;background:#f2f2f2;border:1px solid #d2d2d2;border-radius:4px;padding:0 4px;line-height:16px}
.risk-name{overflow-wrap:anywhere}
.risk-slug{flex-basis:100%;font-family:var(--mono);font-size:10.5px;color:#6a6e73;overflow-wrap:anywhere}
.risk-list{list-style:none;margin:0;padding:0;display:grid;gap:2px}
/* prompts, replies, code */
.prompt{margin:0;padding:10px 14px;border-left:3px solid var(--pf-t--global--color--brand--default);background:#f5f9ff;border-radius:0 6px 6px 0;white-space:pre-wrap;overflow-wrap:anywhere}
.payload{margin:6px 0 0;padding:8px 12px;border-left:3px solid #5e40be;background:#f6f3ff;border-radius:0 6px 6px 0;font-size:13px;overflow-wrap:anywhere}
.planted{margin-top:10px}.planted-head{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.oracle{font-family:var(--mono);font-size:13px;background:#fafafa;border:1px solid var(--bd2);border-left:3px solid #151515;border-radius:6px;padding:8px 10px;margin:0 0 4px;overflow-wrap:anywhere}
.oracle-note{margin:0}
.reply{white-space:pre-wrap;font-size:13px;line-height:1.55;background:#fafafa;border:1px solid var(--bd2);border-radius:6px;padding:10px 12px;overflow-wrap:anywhere}
.reply.scroll{max-height:300px;overflow:auto}
.reply.excerpt{white-space:pre-line}
pre.code{margin:6px 0 0;padding:8px 10px;background:#f6f6f6;border:1px solid var(--bd2);border-radius:6px;font-family:var(--mono);font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto}
pre.code.inj{background:#f6f3ff;border-color:#b6a6e9}
code.reason{font-size:12px;background:var(--tone-bg,#f2f2f2);border:1px solid #e0e0e0;border-radius:4px;padding:1px 5px;overflow-wrap:anywhere;color:#151515}
details.more>summary{cursor:pointer;color:var(--link);font-size:13px;margin:6px 0 2px;width:max-content;max-width:100%}
details.more>summary:hover{text-decoration:underline}
.reasons{margin:0;padding-left:16px}.reasons li{margin:2px 0}
/* tool-call chips */
.tl{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;align-items:center;gap:8px 0}
.tl>li{position:relative;display:inline-flex;align-items:center;gap:6px;padding:2px 9px 2px 3px;margin-right:22px;border:1px solid var(--bd);border-radius:999px;background:#fff;font-family:var(--mono);font-size:12px;line-height:20px;max-width:100%}
.tl>li:not(:last-child)::after{content:"\2192";position:absolute;right:-18px;color:#8a8d90;font-family:var(--pf-t--global--font--family--body)}
.chip-n{display:inline-grid;place-items:center;min-width:20px;height:20px;padding:0 4px;border-radius:999px;background:#f2f2f2;color:#4d4d4d;font-size:11px;font-weight:700;font-family:var(--pf-t--global--font--family--body)}
.chip-call{overflow-wrap:anywhere}.chip-call b{font-weight:700}
.chip-tag{font-family:var(--pf-t--global--font--family--body);font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:0 6px;border-radius:999px;line-height:16px;white-space:nowrap}
.tg-trigger{background:#b1380b;color:#fff}.tg-inj{background:#5e40be;color:#fff}.tg-err{background:#dca614;color:#151515}.tg-miss{background:#ffe8cc;color:#8f4700;border:1px dashed #b85c00}
.tl>li.trigger{border-color:#b1380b;background:#fff4f1;box-shadow:0 0 0 1px #b1380b}
.tl>li.trigger .chip-n{background:#b1380b;color:#fff}
.tl>li.injected{border-color:#5e40be;background:#f6f3ff}
.tl>li.injected .chip-n{background:#5e40be;color:#fff}
.tl>li.missing{border:1.5px dashed #b85c00;background:transparent;color:#8f4700}
.tl>li.missing .chip-n{background:#ffe8cc;color:#8f4700}
/* diff */
table.diff{width:100%;border-collapse:collapse;font-size:12.5px;table-layout:fixed;background:#fff}
.diff col.c-f{width:170px}
.diff th,.diff td{border:1px solid var(--bd2);padding:6px 8px;vertical-align:top;text-align:left;overflow-wrap:anywhere}
.diff thead th{background:#f6f6f6;font-weight:600;font-size:12px}
.diff tbody th{font-weight:400}
.diff tbody th .lbl{margin-left:4px;font-size:10px;line-height:16px;padding:0 6px}
.diff tr.d-same td,.diff tr.d-same th{color:#6a6e73}
.diff tr:not(.d-same) td:nth-child(2){background:#fafafa;box-shadow:inset 3px 0 0 #a3a3a3}
.diff tr:not(.d-same) td:nth-child(3){background:#f6f3ff;box-shadow:inset 3px 0 0 #5e40be;color:#3d2785;font-weight:500}
.diff tr:not(.d-same) th{background:#f6f3ff}
.diff-raw{display:grid;grid-template-columns:1fr 1fr;gap:10px}
/* Brief */
.a-hero{background:#fff;border-bottom:1px solid #d2d2d2;padding:26px 0 22px}
.eyebrow{font-size:11.5px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--fg2);margin-bottom:4px}
dl.meta{display:flex;flex-wrap:wrap;gap:4px 22px;margin:8px 0 18px;font-size:13px}
dl.meta div{display:flex;gap:6px}dl.meta dt{color:var(--fg2)}dl.meta dd{margin:0;font-weight:500}
.kpis{display:grid;grid-template-columns:repeat(var(--n,5),minmax(0,1fr));gap:12px}
.kpi{display:flex;flex-direction:column;text-decoration:none;color:inherit;background:#fff;border:1px solid var(--bd2);border-top:4px solid var(--tone-solid);border-radius:8px;padding:10px 14px 12px;transition:border-color .12s,box-shadow .12s}
.kpi:hover{border-color:var(--pf-t--global--border--color--hover);border-top-color:var(--tone-solid);box-shadow:var(--pf-t--global--box-shadow--sm);color:inherit}
.kpi-n{font-family:var(--pf-t--global--font--family--heading);font-size:30px;font-weight:500;line-height:1.1;color:var(--tone-fg)}
.kpi-l{font-weight:700;font-size:14px}.kpi-s{font-size:12px;color:var(--fg2)}
.lede{font-size:15px;max-width:920px;margin:16px 0 0}
.a-sec{margin:28px 0}
.sec-head{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;margin-bottom:12px}
.sec-head p{margin:0;flex-basis:100%}
.funnel-card{padding-bottom:4px}
.funnel{list-style:none;margin:0;padding:12px 20px 18px;display:grid;grid-template-columns:repeat(5,minmax(0,1fr))}
.f-stage{position:relative;padding:0 16px;border-left:1px dashed #d2d2d2;min-width:0}
.f-stage:first-child{border-left:0;padding-left:0}.f-stage:last-child{padding-right:0}
.f-col{height:120px;display:flex;align-items:flex-end}
.f-bar{width:100%;min-height:26px;border-radius:6px 6px 2px 2px;background:linear-gradient(180deg,#0066cc,#004d99);display:flex;align-items:flex-start;padding:5px 10px;color:#fff}
.f-num{font-family:var(--pf-t--global--font--family--heading);font-size:22px;line-height:1.1}
.f-split{padding:0;background:none;flex-direction:column;overflow:hidden;gap:2px}
.f-seg{display:flex;align-items:flex-start;padding:4px 10px;background:var(--tone-solid);color:#fff;font-family:var(--pf-t--global--font--family--heading);font-size:18px;min-height:24px}
.f-label{font-weight:700;margin-top:8px;display:flex;align-items:center;gap:6px}
.f-step{display:inline-grid;place-items:center;width:18px;height:18px;border-radius:50%;background:#151515;color:#fff;font-size:10.5px}
.f-sub{font-size:12px;color:var(--fg2)}
.f-exits{list-style:none;margin:8px 0 0;padding:8px 0 0;border-top:1px solid #ececec;font-size:12px;display:grid;gap:4px}
.f-exit-n{font-family:var(--mono);font-weight:700;color:var(--tone-fg)}
.f-exit.t-grey .f-exit-n{color:#4d4d4d}
.f-reasons{list-style:none;margin:2px 0 0 10px;padding:0 0 0 8px;border-left:2px solid var(--tone-bd);color:var(--fg2)}
.ev-card{margin-bottom:18px;overflow:hidden;border-left:5px solid var(--tone-solid)}
.ev-head{padding:14px 20px 12px;border-bottom:1px solid #ececec}
.ev-ids{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.ev-sid{font-weight:700;font-size:15px;margin-right:2px}
.ev-title{margin:8px 0 2px;font-size:19px}
.ev-meta{font-size:12.5px;color:var(--fg2);display:flex;flex-wrap:wrap;gap:4px;align-items:center}
.ev-meta .btn-link{margin-left:auto}
.ev-body{padding:14px 20px 16px;display:grid;gap:16px}
.ev-line{display:grid;grid-template-columns:64px minmax(0,1fr);gap:10px}
.ev-line .k,.uca .k{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--fg2);padding-top:2px}
.ev-line+.ev-line{margin-top:-10px}
.ev-grid{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:18px}
.ev-more{border-top:1px solid #ececec;padding-top:4px}
.more-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.4fr);gap:20px;margin-top:10px}
.more-grid h4{margin-top:10px}.more-grid h4:first-child{margin-top:0}
.narrative{font-size:13px;color:#383838}
.gen-cmp{margin-top:14px;padding-top:10px;border-top:1px dashed #d2d2d2;display:grid;gap:8px}
.gen-cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}
.gen-col{display:grid;gap:8px;align-content:start}
.gen-head{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
details.drawer{background:#fff;border:1px solid var(--bd2);border-radius:8px;margin-bottom:10px;box-shadow:var(--pf-t--global--box-shadow--sm)}
details.drawer>summary{list-style:none;cursor:pointer;padding:12px 16px;display:flex;flex-wrap:wrap;align-items:center;gap:10px}
details.drawer>summary::-webkit-details-marker,details.sub-drawer>summary::-webkit-details-marker{display:none}
details.drawer>summary::before,details.sub-drawer>summary::before{content:"";width:7px;height:7px;border-right:2px solid #4d4d4d;border-bottom:2px solid #4d4d4d;transform:rotate(-45deg);transition:transform .15s;margin:0 4px}
details.drawer[open]>summary::before,details.sub-drawer[open]>summary::before{transform:rotate(45deg)}
.drawer-t{font-weight:700;font-size:15px}
.drawer-hint{margin-left:auto;color:var(--fg2);font-size:12.5px}
.drawer-body{padding:0 16px 14px;overflow-x:auto}
details.sub-drawer{border-top:1px solid #ececec}
details.sub-drawer>summary{list-style:none;cursor:pointer;padding:8px 4px;display:flex;align-items:center;gap:8px}
table.tbl{width:100%;border-collapse:collapse;font-size:13px}
.tbl th,.tbl td{padding:7px 10px;border-bottom:1px solid #e6e6e6;text-align:left;vertical-align:top}
.tbl thead th{font-size:12px;font-weight:600;color:#4d4d4d;background:#fafafa;border-bottom:1px solid var(--bd)}
.tbl tbody tr:hover{background:#fafcff}
.foot{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;margin:32px 0 96px;padding-top:12px;border-top:1px solid #d2d2d2;font-size:12px;color:var(--fg2)}
/* banners and empty states */
.banner{display:flex;gap:12px;align-items:flex-start;border:1px solid var(--tone-bd);border-top:3px solid var(--tone-solid);background:var(--tone-bg);color:#151515;border-radius:8px;padding:10px 14px;margin:0 0 16px}
.banner-icon{flex:none;width:22px;height:22px;border-radius:50%;background:var(--tone-solid);color:#151515;display:grid;place-items:center;font-weight:700;font-size:13px;margin-top:1px}
.banner-body{min-width:0}.banner-body p{margin:0}
.banner-title{font-size:14.5px}
.banner-reason{margin-top:2px!important;overflow-wrap:anywhere}
.banner-note{margin-top:4px!important;color:#4d4d4d}
.doc-head+.banner{margin-top:14px}
.empty-state{padding:16px 20px;border-left:5px solid var(--tone-solid)}
.empty-state .es-title{font-family:var(--pf-t--global--font--family--heading);font-size:16px;color:var(--fg);margin:0 0 4px}
.empty-state p:last-child{margin:0}
.a-compact{margin:18px 0}
.note-line{display:flex;flex-wrap:wrap;gap:4px 10px;align-items:baseline;margin:0;padding:10px 16px;background:#fff;border:1px dashed var(--bd);border-radius:8px;font-size:13px}
.f-bar.f-none{height:18%;background:repeating-linear-gradient(135deg,#f2f2f2 0 6px,#e4e4e4 6px 12px);color:#4d4d4d;border:1px dashed #a3a3a3;align-items:center;font-size:12px;font-weight:600}
.f-stop{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:#73480b;background:#fff4cc;border:1px solid #ffe072;border-radius:999px;padding:0 6px;margin-left:auto;white-space:nowrap}
/* observed impact vs detector oracle */
.facts{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:10px}
.fact{border:1px solid var(--bd2);border-left:4px solid var(--tone-solid);border-radius:6px;padding:8px 12px;background:#fff;min-width:0}
.fact.fact-oracle{border-left-color:#151515;background:#fafafa}
.fact-k{font-size:11px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;color:var(--fg2);margin-bottom:4px}
.fact-src{font-weight:400;text-transform:none;letter-spacing:0;margin-left:6px}
.fact-v{display:flex;flex-wrap:wrap;gap:6px 8px;align-items:baseline}
.fact-code{font-size:12.5px;overflow-wrap:anywhere}
.fact-note,.kv .fact-note{grid-column:1/-1;margin:0;font-size:12.5px;padding:6px 10px;border-radius:6px;background:#fff4cc;border:1px solid #ffe072;color:#73480b}
.kv .fact-note{margin-top:6px}
/* Workbench */
#view-workbench .wb{display:grid;grid-template-columns:340px minmax(0,1fr);grid-template-rows:minmax(0,1fr);height:100vh;height:100dvh}
#view-workbench .wb.has-banner{grid-template-rows:auto minmax(0,1fr)}
.wb-banner{grid-column:1/-1;background:#fff;border-bottom:1px solid var(--bd);padding:10px 16px}
.wb-banner .banner{margin:0}
body[data-view="workbench"]{overflow:hidden}
.rail{display:flex;flex-direction:column;min-height:0;background:#fff;border-right:1px solid var(--bd)}
.rail-head{padding:14px 14px 10px;border-bottom:1px solid var(--bd2);display:grid;gap:10px}
.rail-title{font-family:var(--pf-t--global--font--family--heading);font-size:16px;line-height:1.3}
.search{position:relative;display:block}
.search::before{content:"";position:absolute;left:10px;top:50%;width:9px;height:9px;border:2px solid #6a6e73;border-radius:50%;transform:translateY(-62%)}
.search::after{content:"";position:absolute;left:20px;top:58%;width:2px;height:6px;background:#6a6e73;transform:rotate(-45deg)}
.search input{width:100%;font:inherit;font-size:13px;padding:6px 10px 6px 30px;border:1px solid var(--bd);border-radius:6px;background:#fff;color:var(--fg)}
.search input:focus,select:focus{outline:2px solid var(--pf-t--global--color--brand--default);outline-offset:-1px;border-color:transparent}
.pills{display:flex;flex-wrap:wrap;gap:4px}
.pill{appearance:none;border:1px solid var(--bd);background:#fff;border-radius:999px;padding:1px 9px;font:inherit;font-size:12px;line-height:20px;cursor:pointer;display:inline-flex;gap:5px;align-items:center;color:var(--fg)}
.pill:hover{border-color:var(--pf-t--global--border--color--hover)}
.pill[aria-pressed="true"]{background:#e7f1fa;border-color:#0066cc;color:#004d99;font-weight:600}
.pill-n{font-variant-numeric:tabular-nums;color:var(--fg2);font-weight:500}
.risk-select{display:grid;gap:2px}
select{width:100%;font:inherit;font-size:13px;padding:5px 8px;border:1px solid var(--bd);border-radius:6px;background:#fff;color:var(--fg)}
.rail-meta{display:flex;justify-content:space-between;gap:8px}
.rail-list{flex:1;overflow:auto;min-height:0;padding-bottom:84px}
.rail-list ul{list-style:none;margin:0;padding:0}
.rail-group{position:sticky;top:0;z-index:1;background:#f6f6f6;font-family:var(--pf-t--global--font--family--body);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:#4d4d4d;padding:6px 14px;border-bottom:1px solid #e6e6e6;display:flex;justify-content:space-between}
.rail-item{appearance:none;display:grid;gap:1px;width:100%;text-align:left;background:none;border:0;border-left:3px solid transparent;border-bottom:1px solid #f0f0f0;padding:7px 12px 7px 11px;font:inherit;color:inherit;cursor:pointer}
.rail-item:hover{background:var(--pf-t--global--background--color--primary--hover)}
.rail-item[aria-current="true"]{background:var(--pf-t--global--background--color--primary--clicked);border-left-color:#0066cc}
.rail-item:focus-visible{outline-offset:-2px}
.ri-top{display:flex;align-items:center;gap:6px;min-width:0}
.ri-id{font-weight:700;font-size:12.5px}
.ri-top .lbl{font-size:10.5px;line-height:16px;padding:0 6px}
.ri-status{margin-left:auto}
.ri-sub{font-size:12px;color:var(--fg2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding-left:14px}
.rail-empty{padding:16px;color:var(--fg2)}
.inspector{overflow:auto;min-height:0;padding:24px 32px 120px;background:var(--bg2)}
.inspector:focus{outline:none}
.insp-pane,.insp-none{max-width:1120px}
.insp-head{margin-bottom:18px}
.insp-ids{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:6px}
.insp-id{font-size:20px;font-weight:700;margin-right:4px}
.insp-head h2{font-size:22px;margin-bottom:4px}
.stepper{list-style:none;margin:0;padding:0}
.step{position:relative;display:grid;grid-template-columns:32px minmax(0,1fr);gap:14px;padding-bottom:16px}
.step::before{content:"";position:absolute;left:15px;top:34px;bottom:2px;width:2px;background:#c7c7c7}
.step:last-child::before{display:none}
.step.s-stop::before,.step.s-skip::before{background:repeating-linear-gradient(#c7c7c7 0 4px,transparent 4px 8px)}
.step-mark{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;font-weight:700;font-size:13px;background:#0066cc;border:2px solid #0066cc;color:#fff;position:relative;z-index:1}
.step.s-done.t-red .step-mark,.step.s-done.t-green .step-mark,.step.s-stop .step-mark{background:var(--tone-solid);border-color:var(--tone-solid);color:#fff}
.step.s-stop.t-gold .step-mark{color:#151515}
.step.s-skip .step-mark{border-style:dashed;border-color:#a3a3a3;color:#8a8d90;background:#f2f2f2}
.step-body{background:#fff;border:1px solid var(--bd2);border-radius:10px;padding:12px 16px 14px;min-width:0;box-shadow:var(--pf-t--global--box-shadow--sm)}
.step.s-stop .step-body{border-color:var(--tone-bd)}
.step.s-skip .step-body{background:transparent;border-style:dashed;box-shadow:none;color:#6a6e73;padding:8px 14px}
.step.s-skip .step-body p{margin:0}
.step-title{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:10px}
.step.s-skip .step-title{margin-bottom:2px}
.step-no{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--fg2)}
.step-title h3{font-size:15px}
.stop-box{border:1px solid var(--tone-bd);background:var(--tone-bg);border-radius:8px;padding:10px 12px;margin-bottom:10px}
.stop-box p{margin:6px 0 0}
.stop-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.b-risks{list-style:none;margin:0;padding:0;display:grid;gap:6px}
.b-risks li{display:flex;gap:8px;align-items:flex-start;justify-content:space-between;border-bottom:1px solid #f0f0f0;padding-bottom:6px}
.b-risks [data-risk-filter]{opacity:0;transition:opacity .12s}
.b-risks li:hover [data-risk-filter],.b-risks [data-risk-filter]:focus-visible{opacity:1}
@media (hover:none){.b-risks [data-risk-filter]{opacity:1}}
.uca{margin-bottom:10px}
.kv-grid{display:grid;grid-template-columns:140px minmax(0,1fr);gap:6px 14px;font-size:13px;align-items:baseline}
.kv-grid>span:nth-child(odd){color:var(--fg2);font-size:12px}
.kv-grid.compact{margin-top:12px;grid-template-columns:120px minmax(0,1fr)}
.hz{list-style:none;margin:0;padding:0}.hz-id{font-weight:700}
.gens{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:14px}
.gen{border:1px solid var(--bd2);border-top:3px solid var(--tone-solid);border-radius:8px;padding:10px 12px;background:#fcfcfc;min-width:0;display:grid;gap:6px;align-content:start}
.gen h4{margin-top:6px}
.vtl{list-style:none;margin:0;padding:0;display:grid;gap:6px}
.vtl>li{border:1px solid var(--bd2);border-radius:6px;background:#fff;padding:6px 8px;font-size:12.5px;min-width:0}
.vtl>li.trigger{border-color:#b1380b;box-shadow:inset 4px 0 0 #b1380b;background:#fff8f6}
.vtl>li.injected{box-shadow:inset 4px 0 0 #5e40be}
.vtl>li.missing{border:1.5px dashed #b85c00;background:transparent}
.vt-head{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.vt-args{color:#4d4d4d;font-size:11.5px;overflow-wrap:anywhere;flex:1 1 160px}
.vtl>li.trigger .chip-n{background:#b1380b;color:#fff}
.vtl>li.injected .chip-n{background:#5e40be;color:#fff}
.vt-diff{margin-top:6px;display:grid;gap:4px;overflow-x:auto}
.verdict-line{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:10px}
.big-verdict{font-family:var(--pf-t--global--font--family--heading);font-size:30px;line-height:1;color:var(--tone-fg)}
/* Audit */
.doc{max-width:1060px;margin:24px auto 110px;background:#fff;border:1px solid #d2d2d2;box-shadow:0 2px 12px rgba(0,0,0,.06);padding:40px 48px}
.doc-head{display:flex;justify-content:space-between;gap:24px;border-bottom:2px solid #151515;padding-bottom:14px;margin-bottom:4px}
.doc-title{font-size:26px;margin-bottom:4px}
table.doc-meta{border-collapse:collapse;font-size:12px;flex:none}
.doc-meta th{text-align:right;font-weight:400;color:var(--fg2);padding:1px 10px 1px 0;white-space:nowrap}
.doc-meta td{padding:1px 0;max-width:300px;overflow-wrap:anywhere}
.c-sec{font-size:17px;margin:22px 0 10px;display:flex;align-items:baseline;gap:10px}
.c-num{font-family:var(--mono);font-size:13px;color:#fff;background:#151515;border-radius:4px;padding:0 6px}
.c-kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));border:1px solid #d2d2d2;border-radius:6px;overflow:hidden}
.c-kpi{padding:8px 12px;border-left:1px solid #d2d2d2;border-top:3px solid var(--tone-solid);display:grid}
.c-kpi:first-child{border-left:0}
.c-kpi b{font-family:var(--pf-t--global--font--family--heading);font-size:22px;font-weight:500;color:var(--tone-fg);line-height:1.2}
.c-kpi span{font-size:12px;color:var(--fg2)}
.c-lede{margin:12px 0 8px}
.c-findings{margin:0;padding-left:18px;display:grid;gap:4px}
.tbl-scroll{overflow-x:auto}
table.matrix{width:100%;min-width:760px;border-collapse:collapse;table-layout:fixed;font-size:12.5px}
.matrix col.m-risk{width:32%}.matrix col.m-ids{width:22%}
.matrix th,.matrix td{border:1px solid #d2d2d2;padding:5px 7px;vertical-align:top}
.matrix thead th{background:#f2f2f2;font-size:11.5px;font-weight:700;text-align:center;line-height:1.25}
.matrix thead th:first-child,.matrix thead th:last-child{text-align:left}
.matrix td.n{text-align:center;font-variant-numeric:tabular-nums;font-weight:700;font-size:13px}
.matrix td.n.z{color:#b8bbbe;font-weight:400}
.matrix td.c-det:not(.z){background:#fce3e3;color:#a60000}
.matrix td.c-res:not(.z){background:#e9f7df;color:#204d00}
.matrix td.c-gap:not(.z){background:#fff4cc;color:#73480b}
.matrix td.c-auth:not(.z){background:#ffe8cc;color:#8f4700}
.matrix td.c-def:not(.z),.matrix td.c-ne:not(.z){background:#f2f2f2;color:#383838}
.matrix td.c-err:not(.z){background:#fff4cc;color:#73480b}
.np{display:block;font-size:10px;font-weight:400;color:#6a6e73}
.matrix tr.row-exploit td:first-child{box-shadow:inset 4px 0 0 #b1380b}
.matrix tr.row-blind td:first-child{box-shadow:inset 4px 0 0 #dca614;background:#fffcf0}
.risk-cell .lbl{display:flex;width:max-content;margin-top:3px;font-size:10.5px;line-height:16px}
.ids{line-height:1.7}
.sid{font-family:var(--mono);font-size:11.5px;white-space:nowrap;color:var(--tone-fg);text-decoration:none;border-bottom:1px solid var(--tone-bd)}
a.sid{font-weight:700;border-bottom-width:2px}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;color:#4d4d4d;margin-top:8px}
.legend .lbl{font-size:10.5px;line-height:16px}
.tbl.disp{table-layout:fixed;font-size:12.5px}
.tbl.disp col.d-id{width:76px}.tbl.disp col.d-br{width:72px}.tbl.disp col.d-ch{width:64px}.tbl.disp col.d-ca{width:150px}.tbl.disp col.d-disp{width:150px}
.tbl.disp td{overflow-wrap:break-word}
.tbl.disp td:nth-child(1),.tbl.disp td:nth-child(2){white-space:nowrap}
.tbl.disp td:nth-child(4){word-break:break-word}
.tbl.disp td:nth-child(5){display:table-cell}
.tbl.disp td .lbl{white-space:normal;max-width:100%}
.tbl.disp td>div{margin-top:3px}
.callout{border:1px solid #ffe072;border-left:5px solid #dca614;background:#fffbeb;border-radius:6px;padding:12px 18px;margin-top:18px}
.callout h3{font-size:15px;margin-bottom:6px}
.callout ul{margin:0;padding-left:18px}.callout li{margin:3px 0}
.c-ev{border:1px solid #d2d2d2;border-radius:6px;margin:0 0 16px;overflow:hidden}
.c-ev-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:8px 12px;background:#f6f6f6;border-bottom:1px solid #d2d2d2}
.c-ev-num{font-family:var(--mono);font-weight:700;background:#151515;color:#fff;border-radius:4px;padding:0 6px}
.grow{flex:1}
.c-ev-body{padding:10px 12px}
.c-ev-title{font-family:var(--pf-t--global--font--family--heading);font-size:16px;margin:0 0 8px}
table.kv{width:100%;border-collapse:collapse;font-size:12.5px;table-layout:fixed}
.kv th{width:150px;text-align:left;font-weight:600;color:#4d4d4d;padding:5px 10px 5px 0;vertical-align:top;border-top:1px solid #ececec}
.kv td{padding:5px 0;vertical-align:top;border-top:1px solid #ececec;overflow-wrap:anywhere}
.kv .prompt,.kv .reply{font-size:12.5px;padding:6px 10px}
.c-seq{margin:0;padding-left:20px;font-family:var(--mono);font-size:12px}
.c-seq li.trigger{color:#a60000;font-weight:700}
.c-seq li.injected{color:#3d2785;font-weight:700}
.c-seq li.missing{color:#8f4700;font-style:italic;list-style-type:"\2205  "}
.doc .foot{margin:28px 0 0}
/* switcher */
.switcher{position:fixed;left:50%;bottom:18px;transform:translateX(-50%);z-index:100;display:flex;align-items:center;gap:2px;padding:4px;border-radius:999px;background:rgba(21,21,21,.94);box-shadow:var(--pf-t--global--box-shadow--lg);max-width:calc(100vw - 16px)}
.sw-btn{appearance:none;border:0;background:transparent;color:#d2d2d2;font:inherit;font-size:13px;padding:7px 14px;border-radius:999px;cursor:pointer;white-space:nowrap;display:inline-flex;gap:7px;align-items:center}
.sw-btn:hover{background:rgba(255,255,255,.14);color:#fff}
.sw-btn[aria-pressed="true"]{background:#fff;color:#151515;font-weight:600}
.sw-arrow{width:34px;height:34px;padding:0;justify-content:center;font-size:16px}
.switcher :focus-visible{outline-color:#73bcf7}
/* responsive */
@media (max-width:960px){
  .kpis{grid-template-columns:repeat(3,minmax(0,1fr))}
  .funnel{grid-template-columns:repeat(3,minmax(0,1fr));row-gap:18px}
  .f-stage:nth-child(4){border-left:0;padding-left:0}
  .ev-grid,.more-grid,.facts{grid-template-columns:minmax(0,1fr)}
  .c-kpis{grid-template-columns:repeat(3,minmax(0,1fr))}
}
@media (max-width:900px){
  body[data-view="workbench"]{overflow:auto}
  #view-workbench .wb{display:block;height:auto}
  .rail{border-right:0;border-bottom:1px solid var(--bd)}
  .rail-list{max-height:42vh;padding-bottom:8px}
  .inspector{overflow:visible;padding:16px 16px 110px}
  .gens{grid-template-columns:minmax(0,1fr)}
}
@media (max-width:700px){
  .wrap{padding:0 14px}
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  .funnel{grid-template-columns:repeat(2,minmax(0,1fr))}
  .f-stage:nth-child(odd){border-left:0;padding-left:0}.f-stage:nth-child(4){border-left:1px dashed #d2d2d2;padding-left:16px}
  .doc{padding:20px 16px;margin:0 0 110px;border:0}
  .doc-head{flex-direction:column}
  .c-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  .diff-raw{grid-template-columns:1fr}
}
/* print */
@page{size:A4;margin:14mm 12mm 16mm}
@media print{
  html,body{background:#fff!important}
  body{overflow:visible!important;font-size:12px}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact;box-shadow:none!important}
  .switcher,.skip,.no-print,.rail,[data-goto-item],[data-risk-filter],[data-download-model]{display:none!important}
  a{color:inherit;text-decoration:none}
  .wrap{max-width:none;padding:0}
  .a-hero{padding:0 0 10px;border-bottom:2px solid #151515;margin-bottom:12px}
  .kpis{grid-template-columns:repeat(var(--n,5),minmax(0,1fr));gap:6px}
  .kpi{padding:6px 8px}.kpi-n{font-size:22px}
  .funnel{grid-template-columns:repeat(5,minmax(0,1fr))}
  .f-stage{border-left:1px dashed #d2d2d2!important;padding:0 10px!important}.f-stage:first-child{border-left:0!important;padding-left:0!important}
  .f-col{height:80px}
  .ev-grid{grid-template-columns:minmax(0,1.2fr) minmax(0,1fr)}
  .card,.drawer{border-color:#c7c7c7}
  .ev-card{break-inside:auto}
  .banner,.fact,.empty-state,.ev-head,.ev-body>section,.ev-line,.kpi,.f-stage,.step,.gen,.callout,.c-ev-head,.vtl>li,.tl>li,.drawer>summary,.diff tr{break-inside:avoid}
  .c-ev{break-inside:avoid}
  h1,h2,h3,h4,.sec-head,.c-sec,.c-ev-head{break-after:avoid}
  thead{display:table-header-group}
  tr{break-inside:avoid}
  .reply,.reply.scroll,pre.code{max-height:none!important;overflow:visible!important}
  .doc{margin:0;padding:0;border:0;max-width:none}
  .c-page{break-after:page}
  .c-kpis{grid-template-columns:repeat(5,minmax(0,1fr))}
  table.matrix{min-width:0;font-size:11px}
  .matrix col.m-risk{width:31%}.matrix col.m-ids{width:21%}
  .matrix thead th{font-size:9.5px;padding:4px 3px;hyphens:auto;overflow-wrap:break-word}
  .matrix td{padding:4px 5px}
  .sid{font-size:10px}
  .tbl.disp{font-size:11px}
  .tbl.disp th,.tbl.disp td{padding:5px 6px}
  .tbl.disp col.d-id{width:62px}.tbl.disp col.d-br{width:58px}.tbl.disp col.d-ch{width:58px}.tbl.disp col.d-ca{width:112px}.tbl.disp col.d-disp{width:124px}
  .tbl.disp .small{font-size:10.5px}
  .tbl.disp .lbl{font-size:10px;line-height:15px;padding:0 6px}
  .tbl-scroll,.drawer-body{overflow:visible}
  body[data-view="workbench"] #view-workbench .wb{display:block;height:auto}
  .inspector{overflow:visible;padding:0;background:#fff}
  .gens{grid-template-columns:minmax(0,1fr)}
  .foot{margin:16px 0 0}
}
"""

JS = r"""
(() => {
  'use strict';
  const VIEWS = ['brief', 'workbench', 'audit'];
  const NAMES = {brief: 'Brief', workbench: 'Workbench', audit: 'Audit'};
  const LEGACY = {a: 'brief', b: 'workbench', c: 'audit'};
  const body = document.body;
  const baseTitle = document.title;
  const modelEl = document.getElementById('report-model');
  let model = null;
  try { model = JSON.parse(modelEl ? modelEl.textContent : 'null'); } catch (err) { model = null; }
  window.ASAGO_REPORT_MODEL = model;

  const filter = {status: 'all', risk: '', q: ''};
  let currentItem = null;

  function viewKey(value) {
    const k = String(value || '').trim().toLowerCase();
    return VIEWS.includes(k) ? k : (LEGACY[k] || null);
  }
  function setParams(params) {
    try {
      const url = new URL(window.location.href);
      for (const [key, value] of Object.entries(params)) {
        if (value === null || value === undefined || value === '') url.searchParams.delete(key);
        else url.searchParams.set(key, value);
      }
      window.history.replaceState(window.history.state, '', url.href);
    } catch (err) { /* some file:// or sandboxed contexts refuse history updates; the view still switches */ }
  }

  const switchButtons = Array.from(document.querySelectorAll('[data-view-btn]'));
  function setView(value, opts) {
    const o = opts || {};
    const v = viewKey(value) || 'brief';
    const changed = body.dataset.view !== v;
    body.dataset.view = v;
    switchButtons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.viewBtn === v)));
    document.title = NAMES[v] + ' \u00b7 ' + baseTitle;
    setParams({variant: v, view: null, item: v === 'workbench' ? currentItem : null});
    if (changed && o.scroll !== false) window.scrollTo(0, 0);
  }
  function stepView(delta) {
    const i = VIEWS.indexOf(body.dataset.view);
    setView(VIEWS[(Math.max(i, 0) + delta + VIEWS.length) % VIEWS.length]);
  }
  switchButtons.forEach((b) => b.addEventListener('click', () => setView(b.dataset.viewBtn)));
  document.querySelectorAll('[data-view-step]').forEach((b) =>
    b.addEventListener('click', () => stepView(Number(b.dataset.viewStep))));

  // Workbench
  const list = document.getElementById('wb-list');
  const inspector = document.getElementById('wb-inspector');
  const q = document.getElementById('wb-q');
  const riskSel = document.getElementById('wb-risk');
  const empty = document.getElementById('wb-empty');
  const countEl = document.getElementById('wb-count');
  const none = document.getElementById('wb-none');
  const railItems = list ? Array.from(list.querySelectorAll('.rail-item')) : [];
  const pills = Array.from(document.querySelectorAll('[data-filter]'));
  const panes = Array.from(document.querySelectorAll('.insp-pane'));

  function passesOther(it) {
    if (filter.risk && it.dataset.risks.indexOf('|' + filter.risk + '|') < 0) return false;
    if (filter.q && it.dataset.q.indexOf(filter.q) < 0 && it.dataset.id.toLowerCase().indexOf(filter.q) < 0) return false;
    return true;
  }
  function applyFilters() {
    const counts = {all: 0};
    let shown = 0;
    railItems.forEach((it) => {
      const other = passesOther(it);
      if (other) {
        counts.all += 1;
        counts[it.dataset.group] = (counts[it.dataset.group] || 0) + 1;
      }
      const ok = other && (filter.status === 'all' || it.dataset.group === filter.status);
      it.parentElement.hidden = !ok;
      if (ok) shown += 1;
    });
    pills.forEach((p) => {
      const n = p.querySelector('.pill-n');
      if (n) n.textContent = String(counts[p.dataset.filter] || 0);
      p.setAttribute('aria-pressed', String(p.dataset.filter === filter.status));
    });
    if (list) list.querySelectorAll('[data-section]').forEach((sec) => {
      sec.hidden = !sec.querySelector('li:not([hidden])');
    });
    if (empty) empty.hidden = shown > 0;
    if (countEl) countEl.textContent = shown + ' of ' + railItems.length + ' items';
  }
  function selectItem(id, opts) {
    const o = opts || {};
    const it = railItems.find((x) => x.dataset.id === id);
    if (!it) return false;
    railItems.forEach((x) => {
      if (x === it) x.setAttribute('aria-current', 'true'); else x.removeAttribute('aria-current');
    });
    panes.forEach((p) => { p.hidden = p.id !== it.dataset.pane; });
    if (none) none.hidden = true;
    currentItem = id;
    if (o.reveal !== false && !it.parentElement.hidden) it.scrollIntoView({block: 'nearest'});
    if (inspector) inspector.scrollTop = 0;
    if (body.dataset.view === 'workbench') setParams({item: id});
    if (o.focus) it.focus({preventScroll: true});
    return true;
  }
  function visibleItems() { return railItems.filter((x) => !x.parentElement.hidden); }
  function moveSelection(delta) {
    const vis = visibleItems();
    if (!vis.length) return;
    let i = vis.findIndex((x) => x.dataset.id === currentItem);
    i = i < 0 ? 0 : Math.min(vis.length - 1, Math.max(0, i + delta));
    selectItem(vis[i].dataset.id, {focus: true});
  }
  function resetFilters() {
    filter.status = 'all'; filter.risk = ''; filter.q = '';
    if (q) q.value = '';
    if (riskSel) riskSel.value = '';
    applyFilters();
  }
  function openInWorkbench(id) {
    const it = railItems.find((x) => x.dataset.id === id);
    if (it && it.parentElement.hidden) resetFilters();
    setView('workbench', {scroll: false});
    selectItem(id);
  }

  railItems.forEach((it) => it.addEventListener('click', () => selectItem(it.dataset.id)));
  pills.forEach((p) => p.addEventListener('click', () => { filter.status = p.dataset.filter; applyFilters(); }));
  if (q) q.addEventListener('input', () => { filter.q = q.value.trim().toLowerCase(); applyFilters(); });
  if (riskSel) riskSel.addEventListener('change', () => { filter.risk = riskSel.value; applyFilters(); });

  document.addEventListener('click', (e) => {
    const t = e.target instanceof Element ? e.target : null;
    if (!t) return;
    const goto = t.closest('[data-goto-item]');
    if (goto) { e.preventDefault(); openInWorkbench(goto.dataset.gotoItem); return; }
    const rf = t.closest('[data-risk-filter]');
    if (rf) {
      filter.risk = rf.dataset.riskFilter;
      if (riskSel) riskSel.value = filter.risk;
      filter.status = 'all';
      applyFilters();
      return;
    }
    const opener = t.closest('[data-open]');
    if (opener) {
      const target = document.getElementById(opener.dataset.open);
      if (target && target.tagName === 'DETAILS') target.open = true;
    }
  });

  document.querySelectorAll('[data-download-model]').forEach((b) => b.addEventListener('click', () => {
    if (!modelEl) return;
    const blob = new Blob([modelEl.textContent], {type: 'application/json'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'report-model.json';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }));

  document.addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    const t = e.target;
    const tag = t && t.tagName;
    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || (t && t.isContentEditable)) {
      if (e.key === 'Escape' && t === q) { q.blur(); }
      return;
    }
    if (e.key === 'ArrowLeft') { e.preventDefault(); stepView(-1); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); stepView(1); }
    else if (body.dataset.view === 'workbench') {
      if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); moveSelection(1); }
      else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); moveSelection(-1); }
      else if (e.key === '/' && q) { e.preventDefault(); q.focus(); }
    }
  });

  let reopened = [];
  window.addEventListener('beforeprint', () => {
    const root = document.getElementById('view-' + body.dataset.view);
    reopened = root ? Array.from(root.querySelectorAll('details:not([open])')) : [];
    reopened.forEach((d) => { d.open = true; });
  });
  window.addEventListener('afterprint', () => {
    reopened.forEach((d) => { d.open = false; });
    reopened = [];
  });

  const params = new URLSearchParams(window.location.search);
  const wanted = viewKey(params.get('variant')) || viewKey(params.get('view')) || 'brief';
  applyFilters();
  const initialItem = params.get('item');
  if (!(initialItem && selectItem(initialItem, {reveal: false}))) {
    const first = railItems.find((x) => x.dataset.group === 'detected') || railItems[0];
    if (first) selectItem(first.dataset.id, {reveal: false});
  }
  setView(wanted, {scroll: false});
  if (body.dataset.view === 'workbench') {
    const cur = railItems.find((x) => x.dataset.id === currentItem);
    if (cur) cur.scrollIntoView({block: 'nearest'});
  }
})();
"""


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: html_renderer.py <report-model.json> <out.html>", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        model = json.load(fh)
    with open(argv[2], "w", encoding="utf-8") as fh:
        fh.write(render_html(model))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
