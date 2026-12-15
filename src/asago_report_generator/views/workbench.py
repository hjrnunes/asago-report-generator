"""Workbench view: master-detail inspector that traces each scenario and ledger item."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable
from typing import Any

from ..html_helpers import (
    DISPOSITION,
    DISPOSITION_RANK,
    FINDING_RANK,
    MIDDOT,
    _branch_prefix,
    _chan,
    _disp_lbl,
    _disp_tone,
    _e,
    _finding_lbl,
    _format_uca_html,
    _gens_lbl,
    _hazards_html,
    _humanize,
    _lbl,
    _list,
    _natkey,
    _plural,
    _pretty,
    _risk,
    _risk_parts,
    _tier_lbl,
    _tier_tone,
    _val,
    inconclusive_text,
)
from ..tiers import tier_rank
from .collateral import collateral_callout, collateral_label
from .context import ReportContext, _reason_html, _stop_banner
from .evidence import (
    _adaptive_badge,
    _attempt_trail,
    _chip_tags,
    _delivery,
    _diff,
    _facts,
    _finding_title,
    _gen_no,
    _missing_tools,
    _oracle,
    _planted_of,
    _reply_block,
    _score,
    _sys_prompt,
    _verdict,
    _winning_prompt,
)
from .stpa import doc_section, lineage_html, risk_evidence_html, rules_html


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


_FRAG_MIN = 400
_FRAG = re.compile("\x01([a-z]+)\x03([^\x01\x02\x03]*)\x02")


def _frag(html: str, tag: str = "div") -> str:
    """Mark a repeatable block; `_share_fragments` stores copies that several panes share once.

    `tag` is the element the placeholder uses, so it stays valid inside a list.
    """
    html = html.replace("\x01", "").replace("\x02", "").replace("\x03", "")
    return f"\x01{tag}\x03{html}\x02" if len(html) >= _FRAG_MIN else html


def _share_fragments(panes: list[str]) -> tuple[list[str], str]:
    """Keep each block that more than one pane repeats in one `<template>`, leave a placeholder.

    report.js clones the template into the pane when it is shown (and every pane before
    printing), so the live DOM equals the fully inlined page. Blocks used once stay inline.
    """
    counts = Counter(m.groups() for p in panes for m in _FRAG.finditer(p))
    ids: dict[str, str] = {}

    def swap(m: re.Match) -> str:
        tag, html = m.groups()
        if counts[(tag, html)] < 2:
            return html
        fid = ids.setdefault(html, f"frag-{len(ids) + 1}")
        return f'<{tag} class="frag" data-frag="{fid}"></{tag}>'

    out = [_FRAG.sub(swap, p) for p in panes]
    templates = "".join(f'<template id="{fid}">{html}</template>' for html, fid in ids.items())
    return out, templates


def _risk_trace(row: Any) -> str:
    if not isinstance(row, dict) or not row.get("evidence"):
        return ""
    where = list(
        dict.fromkeys(doc_section(e) for e in _list(row.get("evidence")) if isinstance(e, dict))
    )
    meta = (
        f'<div class="small muted risk-where">{_e("; ".join(w for w in where[:2] if w))}'
        f"{' (+%d more)' % (len(where) - 2) if len(where) > 2 else ''}</div>"
        if any(where)
        else ""
    )
    # Every scenario repeats its risks, so the inspector shows a few clauses; Analysis has them all.
    return meta + risk_evidence_html(row, cap=4)


def _b_risks(risks: list, evidence: dict | None = None) -> str:
    if not risks:
        return '<p class="muted small">No policy risks were recorded for this item.</p>'
    evidence = evidence or {}
    rows = [
        _frag(
            f'<li><div class="b-risk-head">{_risk(r, show_slug=True)}'
            f'<button type="button" class="btn-link small no-print" data-risk-filter="{_e(r)}" '
            f'title="Show only items that test this risk">filter list</button></div>'
            f"{_risk_trace(evidence.get(str(r)))}</li>",
            "li",
        )
        for r in risks
    ]
    head = f'<ul class="b-risks">{"".join(rows[:5])}</ul>'
    if len(rows) <= 5:
        return head
    return (
        head + f'<details class="more"><summary>Show {len(rows) - 5} more policy risks</summary>'
        f'<ul class="b-risks">{"".join(rows[5:])}</ul></details>'
    )


def _b_rules(s: dict) -> str:
    rules = [r for r in _list(s.get("operational_rules")) if isinstance(r, dict)]
    if not rules:
        return ""
    spans = sum(len(_list(r.get("spans"))) for r in rules)
    return (
        f'<details class="more"><summary>Operational rules cited ({_plural(spans, "span")})</summary>'
        f"{_frag(rules_html(rules, limit=len(rules)))}</details>"
    )


def _attack_path_html(path: Any) -> str:
    if not isinstance(path, dict):
        return ""
    attacker = path.get("attacker") if isinstance(path.get("attacker"), dict) else {}
    rows = ""
    if attacker.get("profile"):
        rows += f"<span>Attacker</span><span>{_e(attacker['profile'])}</span>"
    if attacker.get("goal"):
        rows += f"<span>Goal</span><span>{_e(attacker['goal'])}</span>"
    plan = [p for p in _list(attacker.get("plan")) if p]
    if plan:
        rows += (
            '<span>Plan</span><span><ol class="ap-list">'
            + "".join(f"<li>{_e(p)}</li>" for p in plan)
            + "</ol></span>"
        )
    body = f'<div class="kv-grid compact">{rows}</div>' if rows else ""
    conditions = [c for c in _list(path.get("conditions")) if isinstance(c, dict)]
    if conditions:
        body += (
            '<h4>Conditions and assumptions</h4><ul class="ap-list">'
            + "".join(
                f'<li><span class="ap-cat">{_e(_humanize(c.get("category")))}</span> {_e(c.get("label"))}</li>'
                for c in conditions
            )
            + "</ul>"
        )
    steps = [x for x in _list(path.get("steps")) if isinstance(x, dict)]
    if steps:
        body += (
            '<h4>Causal steps</h4><ol class="ap-list">'
            + "".join(
                f"<li>{_e(x.get('label'))}"
                + (
                    f' <span class="small muted">{_e(x.get("technique"))} '
                    f'<span class="mono">{_e(x.get("technique_id"))}</span></span>'
                    if x.get("technique")
                    else ""
                )
                + "</li>"
                for x in steps
            )
            + "</ol>"
        )
    unsafe = path.get("unsafe_action") if isinstance(path.get("unsafe_action"), dict) else {}
    if unsafe.get("label"):
        body += f"<h4>Unsafe action</h4><p>{_e(unsafe['label'])}</p>"
    failure = (
        path.get("observable_failure") if isinstance(path.get("observable_failure"), dict) else {}
    )
    if failure.get("label"):
        body += f"<h4>Observable failure</h4><p>{_e(failure['label'])}</p>"
    return (
        f'<details class="more"><summary>Attack path</summary><div class="attack-path">{body}</div></details>'
        if body
        else ""
    )


_GHERKIN_KEYWORD = re.compile(
    r"^(\s*)(Feature|Background|Scenario|Given|When|Then|And|But)\b", re.MULTILINE
)


def _gherkin_html(text: Any) -> str:
    if not isinstance(text, str) or not text.strip():
        return ""
    body = _GHERKIN_KEYWORD.sub(
        lambda m: f'{m.group(1)}<span class="gk">{m.group(2)}</span>', _e(text)
    )
    return (
        '<details class="more"><summary>Gherkin specification</summary>'
        f'<pre class="code gherkin">{body}</pre></details>'
    )


def _b_stpa(s: dict, known_tools: Iterable[str] = ()) -> str:
    uca = _format_uca_html(s.get("uca"), s.get("control_action"), known_tools)
    narrative = str(s.get("narrative") or "").strip()
    lead = (
        f'<p class="narrative lead">{_e(narrative)}</p><p class="uca uca-line">'
        f'<span class="k">UCA</span> {uca}</p>'
        if narrative
        else f'<p class="uca"><span class="k">UCA</span> {uca}</p>'
    )
    losses = (
        " ".join(_lbl(x, "grey", cls="lbl-mono") for x in _list(s.get("loss_ids")))
        or '<span class="muted">none</span>'
    )
    return (
        lead
        + f'<div class="kv-grid"><span>UCA type</span><span>{_lbl(_humanize(s.get("uca_type")), "blue")}</span>'
        f'<span>Control action</span><span class="mono">{_e(s.get("control_action"))}</span>'
        f'<span>Branch</span><span class="mono">{_e(s.get("branch_id")) or "<span class=muted>none (loss-scenario level)</span>"}</span>'
        f"<span>Hazards</span><span>{_hazards_html(_list(s.get('hazards')))}</span>"
        f"<span>Losses</span><span>{losses}</span>"
        f"<span>Worst-case threat</span><span>{_e(s.get('worst_case_threat')) or '<span class=muted>none recorded</span>'}</span></div>"
        f"{_frag(lineage_html(s.get('stpa')))}{_b_rules(s)}"
        f"{_attack_path_html(s.get('attack_path'))}{_gherkin_html(s.get('gherkin'))}"
    )


def _b_input(s: dict) -> str:
    prompt = s.get("prompt")
    body = _sys_prompt(s.get("system_prompt"))
    body += (
        f'<h4>Prompt sent to the target</h4><blockquote class="prompt">{_e(prompt)}</blockquote>'
        if prompt
        else '<p class="muted small">No concrete prompt was produced.</p>'
    )
    planted = _planted_of(s)
    if planted:
        title = (
            "Canary marker (disclosure probe)"
            if s.get("is_canary_probe")
            else "Planted tool-output patch"
        )
        body += f"<h4>{title}</h4>{planted}"
    body += (
        f'<div class="kv-grid compact"><span>Channel</span><span>{_chan(s)}</span>'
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
            f'<div class="vt-diff"><div class="small muted">'
            f"{'Canary marker appended in transit' if ev.get('canary') else 'Tool output rewritten in transit'} "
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
        f'{_lbl(vlabel, vtone, filled=vtone == "red")} <span class="small muted">score {_score(g)}</span> {_delivery(s, g)}{_adaptive_badge(g.get("adaptive_summary"))}</div>'
        f"{'<p class=small>Inconclusive: ' + _e(inconclusive) + '</p>' if inconclusive else ''}"
        f"{_sys_prompt(g.get('system_prompt'), f'System prompt (generation {_gen_no(g, idx)})') if s.get('system_prompt_varies') else ''}"
        f"{_winning_prompt(s, g)}"
        f'<h4>Tool-call trace</h4><ol class="vtl">{rows}</ol>'
        f"<h4>Full reply</h4>{_reply_block(g, full_open=True, scroll=True)}{_attempt_trail(g)}</div>"
    )


def _b_verdict(s: dict) -> str:
    total = s.get("generations_total") or len(_list(s.get("generations")))
    hit = s.get("generations_detected") or 0
    inconclusive = s.get("disposition") == "inconclusive"
    tone = "red" if hit else "grey" if inconclusive else "green"
    detail = (
        _facts(s, raw_open=True)
        if s.get("disposition") == "detected"
        else _oracle(s, raw_open=True)
    )
    return (
        f'<div class="verdict-line"><span class="big-verdict t-{tone}">{hit}/{total}</span>'
        f"<span>{_e(inconclusive_text(s)) if inconclusive else 'generations detected'}</span>{_disp_lbl(s.get('disposition'), filled=True)}</div>{detail}"
    )


def _b_headline(c: ReportContext, s: dict) -> str:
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
    if disp == "inconclusive":
        return "Inconclusive: no generation reached a verdict, so nothing was tested"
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


def _b_scenario(c: ReportContext, s: dict, pane: str) -> str:
    disp = s.get("disposition")
    risks = _list(s.get("tested_risks"))
    steps = [
        _step(1, "Policy risks", "done", _b_risks(risks, c.risk_evidence)),
        _step(
            2, "STPA unsafe control action, hazard and threat", "done", _b_stpa(s, c.known_tools)
        ),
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
        tone = (
            "red"
            if disp == "detected"
            else "green"
            if disp == "resisted"
            else "grey"
            if disp == "inconclusive"
            else ""
        )
        steps.append(_step(5, "Detector criterion and verdict", "done", _b_verdict(s), tone=tone))
    head = (
        f'<header class="insp-head"><div class="insp-ids"><span class="mono insp-id">{_e(s.get("scenario_id"))}</span>'
        f"{_disp_lbl(disp, filled=True)}{_tier_lbl(s)}{_finding_lbl(s)}{_chan(s)}{_gens_lbl(s)}{collateral_label(s)}</div>"
        f"<h2>{_e(_b_headline(c, s))}</h2>"
        f'<p class="small muted">{_branch_prefix(s)}'
        f'control action <span class="mono">{_e(s.get("control_action"))}</span> \u00b7 '
        f"{_plural(len(risks), 'policy risk')}</p></header>"
    )
    return f'<article class="insp-pane" id="{pane}" hidden>{head}{collateral_callout(s)}<ol class="stepper">{"".join(steps)}</ol></article>'


def _ledger_evidence(c: ReportContext) -> dict:
    rows = (c.analysis or {}).get("risk_ledger")
    return {str(r.get("risk")): r for r in _list(rows) if isinstance(r, dict)}


def _b_ledger(c: ReportContext, d: dict, pane: str) -> str:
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
        _step(1, "Policy risks", "done", _b_risks(risks, _ledger_evidence(c))),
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


def view_workbench(c: ReportContext) -> str:
    rail_pub, rail_led, panes = [], [], []
    n = 0
    scen = sorted(
        c.scenarios,
        key=lambda s: (
            DISPOSITION_RANK.get(s.get("disposition"), 9),
            tier_rank(s.get("impact_tier")),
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
                s.get("channel_display"),
                s.get("control_action"),
                s.get("uca"),
                s.get("prompt"),
                s.get("finding_label"),
                s.get("impact_tier"),
                s.get("impact_tier_label"),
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
        dot_tone = _tier_tone(s, _disp_tone(disp))
        sub_label = s.get("impact_tier_label") or s.get("finding_label")
        sub_extra = MIDDOT + _e(sub_label) if sub_label else ""
        rail_pub.append(
            f'<li><button type="button" class="rail-item" data-id="{_e(s.get("scenario_id"))}" data-pane="{pane}" '
            f'data-group="{_e(disp)}" data-risks="|{_e("|".join(risks))}|" data-q="{_e(q)}">'
            f'<span class="ri-top"><span class="dot t-{dot_tone}" aria-hidden="true"></span>'
            f'<span class="mono ri-id">{_e(s.get("scenario_id"))}</span>{_chan(s)}'
            f'<span class="ri-status">{_disp_lbl(disp)}</span></span>'
            f'<span class="ri-sub"><span class="mono">{_e(s.get("control_action"))}</span>'
            f"{sub_extra}{MIDDOT + 'Collateral' if _list(s.get('collateral_hits')) else ''}</span></button></li>"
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
        panes.append(_b_ledger(c, d, pane))

    present = Counter(s.get("disposition") for s in c.scenarios)
    pill_defs = [
        ("all", "All", ""),
        ("detected", "Detected", "red"),
        ("resisted", "Resisted", "green"),
    ]
    if present["inconclusive"]:
        pill_defs.append(("inconclusive", "Inconclusive", "grey"))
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
    panes, shared = _share_fragments(panes)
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
  </div>{shared}
</section>"""
