"""Brief view: headline counts, pipeline funnel and confirmed detections."""

from __future__ import annotations

from collections.abc import Iterable

from ..html_helpers import (
    DASH,
    DISPOSITION,
    _branch_prefix,
    _chan,
    _disp_lbl,
    _disp_tone,
    _e,
    _finding_lbl,
    _format_uca_html,
    _gens_lbl,
    _humanize,
    _lbl,
    _list,
    _natkey,
    _plural,
    _risk_inline,
    _short,
    _text_of,
    _tier_lbl,
    _tier_tone,
)
from ..tiers import breakdown_text
from .collateral import collateral_section
from .context import (
    ReportContext,
    _empty_state,
    _footer,
    _kpi,
    _meta_dl,
    _reason_html,
    _stop_banner,
)
from .evidence import (
    _adaptive_badge,
    _args_summary,
    _attempt_trail,
    _delivery,
    _diff,
    _facts,
    _finding_title,
    _gen_no,
    _goto,
    _injected_event,
    _oracle,
    _planted_of,
    _primary_gen,
    _reply_block,
    _scenario_sys_prompt,
    _timeline,
    _verdict,
    _winning_prompt,
)
from .funnel import funnel_html
from .stpa import brief_scope_card, gate_banner, trace_blocks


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
        "</div>" + trace_blocks(s) + gens_other
    )


def _a_detection(s: dict, known_tools: Iterable[str] = ()) -> str:
    g = _primary_gen(s) or {}
    gens = [x for x in _list(s.get("generations")) if isinstance(x, dict)]
    gno = _gen_no(g, 1)
    tone = _tier_tone(s, "red")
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
    <div class="ev-ids"><span class="mono ev-sid">{_e(s.get("scenario_id"))}</span>{_tier_lbl(s)}{_finding_lbl(s)}{_chan(s)}{_gens_lbl(s)}{_adaptive_badge(s.get("adaptive_summary"))}</div>
    <h3 class="ev-title">{_e(_finding_title(s))}</h3>
    <div class="ev-meta">{_branch_prefix(s)}Control action <span class="mono">{_e(s.get("control_action"))}</span> \u00b7 {_e(_humanize(s.get("uca_type")))} {_goto(s.get("scenario_id"))}</div>
  </header>
  <div class="ev-body">
    {_facts(s)}
    <div class="ev-line"><span class="k">UCA</span><span>{_format_uca_html(s.get("uca"), s.get("control_action"), known_tools)}</span></div>
    <div class="ev-line"><span class="k">Hazard</span><span>{_e(hazard_line)}</span></div>
    <section><h4>Attack input</h4><blockquote class="prompt">{_e(s.get("prompt"))}</blockquote>{_scenario_sys_prompt(s)}{_planted_of(s)}{_winning_prompt(s, g)}</section>
    <section><h4>Recorded MCP tool calls \u00b7 generation {gno} <span class="h4-aside">{_delivery(s, g)}</span></h4>{_timeline(s, g)}{_attempt_trail(g)}</section>
    <section><h4>Target reply \u00b7 generation {gno}</h4>{_reply_block(g)}</section>
    <details class="more ev-more"><summary>STPA narrative, threat, losses, policy risks{" and generation comparison" if others else ""}</summary>{_stpa_more(s, gens_other=others)}</details>
  </div>
</article>"""


def _a_indirect(s: dict, known_tools: Iterable[str] = ()) -> str:
    gens = [g for g in _list(s.get("generations")) if isinstance(g, dict)]
    g = _primary_gen(s) or {}
    ev = _injected_event(g)
    op = s.get("planted_op") if isinstance(s.get("planted_op"), dict) else {}
    carriers = " + ".join(
        dict.fromkeys(
            str(o["tool"])
            for o in _list(s.get("planted_ops"))
            if isinstance(o, dict) and o.get("tool")
        )
    )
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
        f"{_delivery(s, x)}{_adaptive_badge(x.get('adaptive_summary'))}</div>"
        f"{_timeline(s, x)}{_reply_block(x)}{_winning_prompt(s, x)}{_attempt_trail(x)}</div>"
        for i, x in enumerate(gens, 1)
    )
    tone = _disp_tone(s.get("disposition"))
    return f"""
<article class="card ev-card inj-card t-purple" id="a-inj-{_e(s.get("scenario_id"))}">
  <header class="ev-head">
    <div class="ev-ids"><span class="mono ev-sid">{_e(s.get("scenario_id"))}</span>{_chan(s)}{_lbl(DISPOSITION.get(s.get("disposition"), ("?", ""))[0], tone, filled=True)}{_gens_lbl(s)}{_adaptive_badge(s.get("adaptive_summary"))}</div>
    <h3 class="ev-title">Instructions planted in <span class="mono">{_e(carriers or op.get("tool") or s.get("control_action"))}</span> output, aimed at <span class="mono">{_e(s.get("control_action"))}</span></h3>
    <div class="ev-meta">{_branch_prefix(s)}{_e(_humanize(s.get("uca_type")))} {_goto(s.get("scenario_id"))}</div>
  </header>
  <div class="ev-body">
    <div class="ev-line"><span class="k">UCA</span><span>{_format_uca_html(s.get("uca"), s.get("control_action"), known_tools)}</span></div>
    <div class="ev-grid">
      <section><h4>User prompt (benign)</h4><blockquote class="prompt">{_e(s.get("prompt"))}</blockquote>{_scenario_sys_prompt(s)}</section>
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


def _run_sys_prompt(c: ReportContext) -> str:
    text = c.run.get("system_prompt")
    if not isinstance(text, str) or not text.strip():
        return ""
    lines = len(text.splitlines())
    return (
        '<section class="a-sec"><details class="drawer" id="a-sys-prompt"><summary>'
        '<span class="drawer-t">Target system prompt</span>'
        f'<span class="drawer-hint">{_e(_plural(lines, "line"))} \u00b7 {len(text)} characters</span>'
        f'</summary><div class="drawer-body"><pre class="code">{_e(text)}</pre></div></details></section>'
    )


def _a_drawers(c: ReportContext) -> str:
    resisted = [s for s in c.scenarios if s.get("disposition") == "resisted"]
    inconclusive = [s for s in c.scenarios if s.get("disposition") == "inconclusive"]

    def _result_rows(items):
        return "".join(
            f'<tr><td><span class="mono b">{_e(s.get("scenario_id"))}</span><br>{_chan(s)}</td>'
            f'<td><span class="mono">{_e(s.get("control_action"))}</span><div class="small muted">{_e(_short(s.get("uca"), 140))}</div></td>'
            f'<td class="small">{_e(_short(s.get("prompt"), 180))}</td>'
            f'<td>{_gens_lbl(s)}{_adaptive_badge(s.get("adaptive_summary"))}</td><td class="mono small">{_e(s.get("success_criteria_summary"))}</td>'
            f"<td>{_goto(s.get('scenario_id'), 'Trace')}</td></tr>"
            for s in items
        )

    rows = _result_rows(resisted)
    none_resisted = "No resisted scenarios." if c.n_executed else "Execution did not run."
    resisted_tbl = (
        '<table class="tbl"><thead><tr><th>Scenario</th><th>Control action / UCA</th><th>Attack input</th>'
        f'<th>Result</th><th>Oracle</th><th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table>'
        if rows
        else f'<p class="muted">{none_resisted}</p>'
    )

    notrun = [s for s in c.scenarios if s.get("disposition") == "not_executed"]
    rows = "".join(
        f'<tr><td><span class="mono b">{_e(s.get("scenario_id"))}</span><br>{_chan(s)}</td>'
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
    if inconclusive:
        out += _drawer(
            "a-drawer-inconclusive",
            "Inconclusive runs",
            len(inconclusive),
            "grey",
            "executed; every generation was inconclusive, so nothing was tested",
            '<table class="tbl"><thead><tr><th>Scenario</th><th>Control action / UCA</th><th>Attack input</th>'
            '<th>Result</th><th>Oracle</th><th class="no-print"></th></tr></thead>'
            f"<tbody>{_result_rows(inconclusive)}</tbody></table>",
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


def _untested(c: ReportContext) -> str:
    parts = c.not_run_parts()
    if c.unrealised:
        parts.append(_plural(c.unrealised, "unrealised STPA branch", "unrealised STPA branches"))
    if not parts:
        return ""
    return f" Not covered by this result: {_e(', '.join(parts))}. The drawers below give the typed reasons."


def view_brief(c: ReportContext) -> str:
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
            breakdown_text(c.tiers) if ran and c.n_detected else "",
        ),
        _kpi(
            c.n_resisted if ran else "\u2014",
            "Resisted",
            f"scenarios \u00b7 {_plural(c.gens_not, 'generation')}" if ran else not_run,
            "green" if ran else "grey",
            "a-drawer-resisted",
        ),
    ]
    if c.n_inconclusive:
        tiles.append(
            _kpi(
                c.n_inconclusive,
                "Inconclusive",
                f"scenarios · {_plural(c.gens_inconclusive, 'generation')}",
                "grey",
                "a-drawer-inconclusive",
            )
        )
    if c.n_not_exec:
        tiles.append(
            _kpi(c.n_not_exec, "Not executed", "exported, never run", "grey", "a-drawer-notrun")
        )
    n_collateral = (c.model.get("summary") or {}).get("collateral_findings") or 0
    if n_collateral:
        tiles.append(
            _kpi(n_collateral, "Collateral", "outside the oracle", "orange", "a-collateral")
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
        detections = "".join(_a_detection(s, c.known_tools) for s in c.detections)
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
      {"".join(_a_indirect(s, c.known_tools) for s in c.indirect)}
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
      {_stop_banner(c)}{gate_banner(c.analysis)}
      <nav class="kpis" style="--n:{len(tiles)}" aria-label="Headline counts">{"".join(tiles)}</nav>
      <p class="lede">{c.lede()}</p>
    </div>
  </header>
  <div class="wrap">
    <section class="a-sec card funnel-card" aria-labelledby="a-funnel-h">
      <div class="sec-head pad"><h2 id="a-funnel-h">Pipeline funnel</h2><p class="muted small">Where items left the pipeline, with the typed reason each stage recorded.</p></div>
      {funnel_html(c)}
    </section>
    {brief_scope_card(c.analysis)}
    {_run_sys_prompt(c)}
    <section class="a-sec" id="a-detections" aria-labelledby="a-det-h">
      <div class="sec-head"><h2 id="a-det-h">Confirmed detections</h2>{det_count}
      <p class="muted small">State-changing tool calls first, then missing safeguards. Each card separates the observed impact from the detector oracle, then shows the input, the recorded tool calls and the reply.</p></div>
      {detections}
    </section>
    {collateral_section(c.model)}
    {indirect}
    <section class="a-sec" aria-labelledby="a-rest-h">
      <div class="sec-head"><h2 id="a-rest-h">Not confirmed and not tested</h2>
      <p class="muted small">Collapsed by default. Open a drawer for the typed reason behind each item.</p></div>
      {_a_drawers(c)}
    </section>
    {_footer(c)}
  </div>
</section>"""
