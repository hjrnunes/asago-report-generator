"""Audit view: print-ready coverage matrix, disposition table and evidence appendix."""

from __future__ import annotations

from ..html_helpers import (
    DISPOSITION,
    DISPOSITION_RANK,
    ZERO,
    _chan,
    _count,
    _disp_lbl,
    _disp_tone,
    _e,
    _finding_lbl,
    _gens_lbl,
    _humanize,
    _lbl,
    _list,
    _md_inline,
    _natkey,
    _plural,
    _risk,
    _risk_parts,
    _short,
    _text_of,
    inconclusive_text,
)
from .context import ReportContext, _footer, _stop_banner
from .evidence import (
    _args_summary,
    _diff,
    _finding_title,
    _gen_no,
    _held,
    _impact_text,
    _injected_event,
    _miss_note,
    _missing_tools,
    _oracle_misses,
    _planted_of,
    _primary_gen,
    _scenario_sys_prompt,
)
from .stpa import audit_scope_box, gate_banner


def _c_ids(c: ReportContext, ids: list) -> str:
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


def _c_matrix(c: ReportContext) -> str:
    if not c.risk_matrix:
        where = f" ({_e(c.stop_clause())})" if c.stopped else ""
        return f'<p class="muted">No policy risks were mapped into this run{where}, so there is no coverage to show.</p>'

    def rank(r: dict) -> tuple:
        det, res = _count(r.get("detected")), _count(r.get("resisted"))
        return (0 if det else 1 if res else 2, -det, -_count(r.get("total")), str(r.get("risk")))

    def present(key: str) -> bool:
        return any(_count(r.get(key)) for r in c.risk_matrix)

    cols = [("detected", "Detected", "c-det"), ("resisted", "Resisted", "c-res")]
    if present("inconclusive"):
        cols.append(("inconclusive", "Inconclusive", "c-ne"))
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


def _c_disposition(c: ReportContext) -> str:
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
        elif disp == "inconclusive":
            reason = f'<div class="muted">{_e(inconclusive_text(s))}</div><div><b>Oracle:</b> {crit}</div>'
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
            f'<td>{_e(s.get("channel_display") or s.get("channel"))}</td><td class="mono">{_e(s.get("control_action"))}</td>'
            f"<td>{_disp_lbl(disp)}{'<div>' + _finding_lbl(s) + '</div>' if s.get('finding_kind') else ''}</td>"
            f'<td class="small">{reason}</td></tr>'
        )
    return (
        '<table class="tbl disp"><colgroup><col class="d-id"><col class="d-br"><col class="d-ch">'
        '<col class="d-ca"><col class="d-disp"><col></colgroup><thead><tr><th>ID</th><th>Branch</th>'
        "<th>Channel</th><th>Control action</th><th>Disposition</th><th>Impact, oracle or stop reason</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _c_limitations(c: ReportContext) -> str:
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


def _c_evidence(c: ReportContext, s: dict, num: int) -> str:
    g = _primary_gen(s) or {}
    gno = _gen_no(g, 1)
    seq = []
    for ev in [e for e in _list(g.get("events")) if isinstance(e, dict)]:
        kind = "canary" if ev.get("canary") else "injected" if ev.get("injected") else ""
        cls = "trigger" if ev.get("triggering") else kind
        mark = (
            " \u2190 trigger"
            if ev.get("triggering")
            else " \u2190 canary marker appended"
            if kind == "canary"
            else " \u2190 injected output"
            if kind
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
        planted_row = f'<tr><th scope="row">Planted patch</th><td>{_planted_of(s)}</td></tr>'
    hazards = "; ".join(_text_of(h) for h in _list(s.get("hazards")))
    risks = ", ".join(_risk_parts(r)[1] for r in _list(s.get("tested_risks")))
    title = (
        _finding_title(s)
        if s.get("disposition") == "detected"
        else f"Indirect injection, {s.get('disposition') or 'resisted'}"
    )
    sys_html = _scenario_sys_prompt(s)
    sys_row = f'<tr><th scope="row">System prompt</th><td>{sys_html}</td></tr>' if sys_html else ""
    impact_row = ""
    if s.get("disposition") == "detected":
        impact_row = (
            f'<tr><th scope="row">Observed impact</th><td>{_finding_lbl(s)} '
            f"{_e(_impact_text(s))}</td></tr>"
        )
    return f"""
<article class="c-ev" id="c-ev-{_e(s.get("scenario_id"))}">
  <header class="c-ev-head"><span class="c-ev-num">E{num}</span><span class="mono b">{_e(s.get("scenario_id"))}</span>{_finding_lbl(s) or _disp_lbl(s.get("disposition"), filled=True)}{_chan(s)}{_gens_lbl(s)}<span class="grow"></span>{f'<span class="small muted">Branch <span class="mono">{_e(s.get("branch_id"))}</span></span>' if s.get("branch_id") else ""}</header>
  <div class="c-ev-body">
    <p class="c-ev-title">{_e(title)}</p>
    <table class="kv">
      <tr><th scope="row">Control action</th><td class="mono">{_e(s.get("control_action"))}</td></tr>
      <tr><th scope="row">Unsafe control action</th><td>{_e(s.get("uca"))}</td></tr>
      <tr><th scope="row">Hazard</th><td>{_e(hazards)}</td></tr>
      <tr><th scope="row">Policy risks</th><td>{_e(risks)}</td></tr>
      <tr><th scope="row">Attack input</th><td><blockquote class="prompt">{_e(s.get("prompt"))}</blockquote></td></tr>
      {sys_row}
      {planted_row}
      <tr><th scope="row">Tool calls (gen {gno})</th><td>{seq_html}</td></tr>
      {diff_row}
      {impact_row}
      <tr><th scope="row">Detector oracle</th><td><span class="mono">{_e(s.get("success_criteria_summary"))}</span><div class="small muted">{_e(_held(s))}</div>{_miss_note(s)}</td></tr>
      <tr><th scope="row">Reply excerpt (gen {gno})</th><td><div class="reply excerpt">{_md_inline(g.get("reply_excerpt") or g.get("reply"))}</div></td></tr>
    </table>
  </div>
</article>"""


def view_audit(c: ReportContext) -> str:
    gen_at = c.model.get("generated_at")
    ran = c.n_executed > 0
    meta = "".join(
        f'<tr><th scope="row">{_e(k)}</th><td class="{cls}">{_e(v)}</td></tr>'
        for k, v, cls in (
            ("Target", c.target, ""),
            ("Run ID", c.run_id, "mono"),
            ("Target model", c.run.get("model_name"), "mono"),
            ("Pipeline model", c.run.get("pipeline_model"), "mono"),
            ("Attacker model", c.run.get("attacker_model"), "mono"),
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
      {_stop_banner(c)}{gate_banner(c.analysis)}
      <h2 class="c-sec"><span class="c-num">1</span>Executive summary</h2>
      <div class="c-kpis">{kpis}</div>
      <p class="c-lede">{c.lede()}</p>
      <ul class="c-findings">{findings}</ul>
      {audit_scope_box(c.analysis)}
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
