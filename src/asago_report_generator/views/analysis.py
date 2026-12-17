"""Analysis view: policy-risk funnel, the STPA model and the full risk disposition ledger."""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..html_helpers import _e, _humanize, _lbl, _list, _natkey, _plural, _risk, _short
from .context import ReportContext, _empty_state, _footer, _stop_banner
from .stpa import (
    CARRIED,
    LEDGER,
    gate_banner,
    ledger_lbl,
    losses_table,
    obs_bar,
    out_of_scope_html,
    policy_sections_drawer,
    risk_counts,
    risk_evidence_html,
    rules_table_drawer,
    scope,
    status_pills,
    stpa_funnel,
)

_SCENARIO_LINKS = 6


def _q(*parts: Any) -> str:
    return _e(" ".join(str(p) for p in parts if p).lower())


def _scenario_links(ids: list) -> str:
    ids = [str(i) for i in ids if i]
    if not ids:
        return '<span class="muted">\u2014</span>'
    shown = " ".join(
        f'<a class="sid" href="#" data-goto-item="{_e(i)}">{_e(i)}</a>'
        for i in ids[:_SCENARIO_LINKS]
    )
    more = len(ids) - _SCENARIO_LINKS
    tail = (
        f' <span class="muted small" title="{_e(", ".join(ids[_SCENARIO_LINKS:]))}">+{more}</span>'
        if more > 0
        else ""
    )
    return f'<span class="ids">{shown}{tail}</span>'


def _ids(ids: list) -> str:
    text = ", ".join(str(i) for i in ids if i)
    return (
        f'<span class="mono small">{_e(text)}</span>'
        if text
        else '<span class="muted">\u2014</span>'
    )


def _stat(n: Any, label: str, sub: str = "") -> str:
    sub_html = f'<span class="an-stat-s">{_e(sub)}</span>' if sub else ""
    return f'<div class="an-stat"><b>{_e(n)}</b><span class="an-stat-l">{_e(label)}</span>{sub_html}</div>'


def _strip(a: dict) -> str:
    rc, st = risk_counts(a), stpa_funnel(a)
    tiles = []
    if rc["mapped"] is not None:
        tiles.append(
            _stat(rc["mapped"], "Mapped risks", f"from {_plural(len(rc['docs']), 'document')}")
        )
    if st:
        hc = st.get("handoff_counts") or {}
        advs = Counter(x.get("access_basis") for x in _list(a.get("adversary_assumptions")))
        ext = int(st.get("entities") or 0) - int(st.get("entities_in_boundary") or 0)
        tiles += [
            _stat(rc["expressed"], "Expressed risks", f"{rc['outside']} outside boundary"),
            _stat(st.get("losses", 0), "Losses"),
            _stat(
                st.get("vulnerabilities", 0),
                "Hazards",
                f"{st.get('system_constraints', 0)} system constraints",
            ),
            _stat(
                st.get("entities", 0),
                "Entities",
                f"{st.get('entities_in_boundary', 0)} inside \u00b7 {ext} external",
            ),
            _stat(
                st.get("control_actions", 0),
                "Control actions",
                f"{st.get('information_flows', 0)} information flows",
            ),
            _stat(st.get("ucas", 0), "UCAs"),
            _stat(
                st.get("loss_scenarios", 0),
                "Loss scenarios",
                f"{hc.get('agent_testable_scenarios', 0)} agent-testable \u00b7 "
                f"{hc.get('downstream_fault_scenarios', 0)} downstream",
            ),
            _stat(st.get("requirements", 0), "Requirements"),
            _stat(
                st.get("adversary_assumptions", 0),
                "Adversaries",
                f"{advs['evidenced']} evidenced \u00b7 {advs['assumed']} assumed",
            ),
        ]
    return f'<div class="an-strip">{"".join(tiles)}</div>'


def _pills(table: str, dim: str, options: list, current: str) -> str:
    """Filter pills; ``options`` holds (value, label, count) and value "" means no filter."""
    return (
        '<div class="pills" role="group">'
        + "".join(
            f'<button type="button" class="pill" data-an-pill="{table}" data-dim="{dim}" data-v="{_e(v)}" '
            f'aria-pressed="{"true" if v == current else "false"}">{_e(label)}'
            f'<span class="pill-n">{n}</span></button>'
            for v, label, n in options
        )
        + "</div>"
    )


def _search(table: str, placeholder: str) -> str:
    return (
        f'<label class="search an-search"><span class="sr-only">{_e(placeholder)}</span>'
        f'<input type="search" data-an-search="{table}" placeholder="{_e(placeholder)}" autocomplete="off"></label>'
    )


def _filter_bar(table: str, controls: str) -> str:
    return (
        f'<div class="an-filters no-print">{controls}'
        f'<span class="small muted an-count" data-an-count="{table}"></span></div>'
    )


def _table(table: str, cols: str, rows: list[str], empty: str) -> str:
    return (
        f'<div class="tbl-scroll"><table class="tbl an-tbl an-{table}"><thead><tr>{cols}</tr></thead>'
        f'<tbody data-an-rows="{table}">{"".join(rows)}</tbody></table></div>'
        f'<p class="muted small an-none" data-an-none="{table}" hidden>{_e(empty)}</p>'
    )


def _row(table_k: str, q: str, cells: str, hidden: bool = False) -> str:
    return f'<tr data-an-row data-k="{_e(table_k)}" data-q="{q}"{" hidden" if hidden else ""}>{cells}</tr>'


def _control_structure(a: dict) -> str:
    ents = [e for e in _list(a.get("entities")) if isinstance(e, dict)]

    def ent_list(inside: bool) -> str:
        items = "".join(
            f'<li><span class="mono hz-id">{_e(e.get("id"))}</span> {_e(e.get("name"))} '
            f'<span class="muted small">{_e(_humanize(e.get("kind")).lower())}</span></li>'
            for e in ents
            if bool(e.get("in_boundary")) == inside
        )
        return f'<ul class="hz">{items or "<li class=muted>none</li>"}</ul>'

    cas = "".join(
        f'<tr><td class="mono b">{_e(x.get("id"))}</td><td class="mono">{_e(x.get("label"))}</td>'
        f"<td>{_e(_humanize(x.get('temporality')))}{' \u00b7 stop command' if x.get('is_stop_command') else ''}</td></tr>"
        for x in _list(a.get("control_actions"))
    )
    flows = "".join(
        f'<tr><td class="mono b">{_e(f.get("id"))}</td><td>{_e(f.get("item_label") or f.get("item_id"))}</td>'
        f"<td>{_e(f.get('source_name'))} \u2192 {_e(f.get('sink_name'))}</td></tr>"
        for f in _list(a.get("information_flows"))
    )
    advs = "".join(
        f'<tr><td class="mono b">{_e(x.get("id"))}</td><td>{_e(_humanize(x.get("actor_role")))}</td>'
        f"<td>{_e(', '.join(str(v) for v in _list(x.get('verbs'))))}</td><td>{_e(x.get('locus_label'))}</td>"
        f"<td>{_lbl(x.get('access_basis') or 'unknown', 'green' if x.get('access_basis') == 'evidenced' else 'gold', outline=True)}"
        f'<div class="small muted">{_e(x.get("rationale"))}</div></td></tr>'
        for x in _list(a.get("adversary_assumptions"))
    )

    def tbl(head: str, body: str, empty: str) -> str:
        if not body:
            return f'<p class="muted small">{_e(empty)}</p>'
        return f'<div class="tbl-scroll"><table class="tbl"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'

    st = stpa_funnel(a)
    hint = (
        f"{st.get('entities', 0)} entities \u00b7 {st.get('control_actions', 0)} control actions \u00b7 "
        f"{st.get('information_flows', 0)} flows \u00b7 {st.get('adversary_assumptions', 0)} adversary assumptions"
    )
    return (
        '<details class="drawer" id="an-structure"><summary><span class="drawer-t">Control structure and threat surface</span>'
        f'<span class="drawer-hint">{_e(hint)}</span></summary><div class="drawer-body">'
        f'<div class="an-cols"><div><h4>Inside the boundary</h4>{ent_list(True)}</div>'
        f"<div><h4>External</h4>{ent_list(False)}</div></div>"
        f"<h4>Control actions</h4>{tbl('<th>ID</th><th>Action</th><th>Temporality</th>', cas, 'No control actions recorded.')}"
        f"<h4>Information flows</h4>{tbl('<th>ID</th><th>Information</th><th>Source \u2192 sink</th>', flows, 'No information flows recorded.')}"
        f"<h4>Adversary assumptions</h4>{tbl('<th>ID</th><th>Actor</th><th>Verbs</th><th>Locus</th><th>Access basis</th>', advs, 'No adversary assumptions recorded.')}"
        "</div></details>"
    )


def _ucas(a: dict) -> str:
    ucas = [u for u in _list(a.get("ucas")) if isinstance(u, dict)]
    if not ucas:
        return _empty_state("No unsafe control actions", "The analysis recorded no UCAs.")
    labels = {
        x.get("id"): x.get("label") for x in _list(a.get("control_actions")) if isinstance(x, dict)
    }
    types = Counter(str(u.get("type") or "") for u in ucas)
    actions = sorted({str(u.get("action") or "") for u in ucas}, key=_natkey)
    rows = []
    for u in ucas:
        cc = u.get("controller_constraint")
        cc_html = (
            f'<div class="small an-cc"><span class="k">Controller constraint</span> {_e(cc)}</div>'
            if cc
            else ""
        )
        ls = _list(u.get("loss_scenarios"))
        rows.append(
            _row(
                f"ca={u.get('action')} type={u.get('type')}",
                _q(u.get("id"), labels.get(u.get("action")), u.get("statement"), cc),
                f'<td class="mono b">{_e(u.get("id"))}</td>'
                f'<td><span class="mono">{_e(labels.get(u.get("action")) or u.get("action"))}</span>'
                f'<div class="small muted mono">{_e(u.get("action"))}</div></td>'
                f"<td>{_lbl(_humanize(u.get('type')), 'blue')}</td>"
                f"<td>{_e(u.get('statement'))}{cc_html}</td>"
                f'<td class="n">{len(ls)}</td><td>{_scenario_links(_list(u.get("scenario_ids")))}</td>',
            )
        )
    select = (
        '<label class="an-select"><span class="small muted">Control action</span>'
        '<select data-an-select="uca" data-dim="ca"><option value="">All control actions</option>'
        + "".join(
            f'<option value="{_e(x)}">{_e(labels.get(x) or x)} ({_e(x)})</option>' for x in actions
        )
        + "</select></label>"
    )
    pills = _pills(
        "uca",
        "type",
        [("", "All types", len(ucas))] + [(t, _humanize(t), n) for t, n in sorted(types.items())],
        "",
    )
    controls = select + pills + _search("uca", "Search UCAs")
    cols = "<th>UCA</th><th>Control action</th><th>Type</th><th>Statement</th><th>Loss scenarios</th><th>Published scenarios</th>"
    return _filter_bar("uca", controls) + _table("uca", cols, rows, "No UCA matches these filters.")


def _requirements(a: dict) -> str:
    reqs = [r for r in _list(a.get("requirements")) if isinstance(r, dict)]
    if not reqs:
        return _empty_state(
            "No safety requirements", "The analysis handed over no safety requirements."
        )
    kinds = Counter(str(r.get("evidence_kind") or "unclassified") for r in reqs)
    rows = []
    for r in reqs:
        kind = r.get("evidence_kind") or "unclassified"
        role = r.get("observation_role") or "none"
        rows.append(
            _row(
                f"kind={kind} role={role}",
                _q(
                    r.get("id"),
                    r.get("statement"),
                    kind,
                    role,
                    " ".join(_list(r.get("loss_scenarios"))),
                ),
                f'<td class="mono b">{_e(r.get("id"))}</td>'
                f'<td>{_e(r.get("statement"))}<div class="small muted">{_e(_humanize(r.get("direction")))}'
                f"{' \u00b7 ' + _e(r.get('completion')) if r.get('completion') else ''}</div></td>"
                f'<td>{_lbl(kind, "teal", cls="lbl-mono")}<div class="small muted">{_e(role)}</div></td>'
                f"<td>{_ids(_list(r.get('loss_scenarios')))}</td>"
                f"<td>{_scenario_links(_list(r.get('scenario_ids')))}</td>",
            )
        )
    pills = _pills(
        "req",
        "kind",
        [("", "All evidence kinds", len(reqs))]
        + [(k, k, n) for k, n in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0]))],
        "",
    )
    cols = "<th>Requirement</th><th>Statement</th><th>Evidence</th><th>Loss scenarios</th><th>Published scenarios</th>"
    return _filter_bar("req", pills + _search("req", "Search requirements")) + _table(
        "req", cols, rows, "No requirement matches these filters."
    )


def _ledger(a: dict) -> str:
    rows_data = [r for r in _list(a.get("risk_ledger")) if isinstance(r, dict)]
    if not rows_data:
        return _empty_state(
            "No policy risks", "Neither the map nor the analyse output lists any policy risk."
        )
    counts = Counter(r.get("disposition") for r in rows_data)
    carried = sum(counts[d] for d in CARRIED)
    current = "carried" if carried else ""
    options = [("carried", "Carried to tests", carried)] if carried else []
    options += [(d, LEDGER[d][0], counts[d]) for d in LEDGER if counts[d]]
    options.append(("", "All", len(rows_data)))
    rows = []
    for r in rows_data:
        disp = r.get("disposition")
        toks = f"d={disp}" + (" d=carried" if disp in CARRIED else "")
        status = r.get("analysis_status")
        analysis = (
            f'{_e(_humanize(status))}<div class="small muted mono">{_e(", ".join(_list(r.get("losses"))))}</div>'
            if status
            else '<span class="muted">no disposition</span>'
        )
        stpa = (
            f"{int(r.get('tested_by_count') or 0)} tested by"
            f'<div class="small muted">{int(r.get("motivated_by_count") or 0)} motivated by</div>'
        )
        reason = r.get("reason")
        reason_html = (
            f'<span class="small" title="{_e(reason)}">{_e(_short(reason, 220))}</span>'
            if reason
            else ""
        )
        rows.append(
            _row(
                toks,
                _q(
                    r.get("risk"),
                    r.get("risk_name"),
                    r.get("taxonomy"),
                    reason,
                    LEDGER.get(disp, ("",))[0],
                ),
                f'<td class="risk-cell" title="{_e(r.get("risk_name"))}">{_risk(r.get("risk"), show_slug=True)}'
                f"{risk_evidence_html(r)}</td>"
                f"<td>{ledger_lbl(disp)}</td><td>{analysis}</td><td>{stpa}</td>"
                f"<td>{_scenario_links(_list(r.get('scenario_ids')))}</td><td>{reason_html}</td>",
                hidden=bool(current) and disp not in CARRIED,
            )
        )
    legend = "".join(f"<li>{ledger_lbl(d)} {_e(LEDGER[d][2])}</li>" for d in LEDGER if counts[d])
    cols = "<th>Policy risk</th><th>Disposition</th><th>STPA disposition</th><th>STPA tests</th><th>Published scenarios</th><th>Reason</th>"
    return (
        _filter_bar(
            "ledger", _pills("ledger", "d", options, current) + _search("ledger", "Search risks")
        )
        + _table("ledger", cols, rows, "No risk matches these filters.")
        + f'<ul class="an-legend small">{legend}</ul>'
    )


def _diagnostics(a: dict) -> str:
    gate = a.get("gate") or {}
    st = stpa_funnel(a)
    findings = "".join(
        f'<tr><td class="mono">{_e(f.get("rule"))}</td><td>{_lbl(f.get("severity"), "red" if f.get("severity") == "error" else "gold")}</td>'
        f'<td class="n">{int(f.get("count") or 0)}</td><td class="n">{int(f.get("open") or 0)}</td><td class="small">{_e(f.get("example"))}</td></tr>'
        for f in _list(gate.get("findings_by_rule"))
    )
    cost = " \u00b7 ".join(
        f"{v:,} {k}"
        for k, v in (
            ("requests", st.get("requests")),
            ("input tokens", st.get("input_tokens")),
            ("output tokens", st.get("output_tokens")),
        )
        if isinstance(v, int)
    )
    table = (
        '<div class="tbl-scroll"><table class="tbl"><thead><tr><th>Rule</th><th>Severity</th><th>Findings</th><th>Open</th>'
        f"<th>Example</th></tr></thead><tbody>{findings}</tbody></table></div>"
        if findings
        else '<p class="muted small">The analysis recorded no findings.</p>'
    )
    return (
        '<details class="drawer" id="an-diagnostics"><summary><span class="drawer-t">Analysis diagnostics</span>'
        f'<span class="drawer-hint">{_e(cost)}</span></summary><div class="drawer-body">{table}</div></details>'
    )


def _sec(num: int, anchor: str, title: str, note: str, body: str) -> str:
    return (
        f'<section class="a-sec" id="{anchor}" aria-labelledby="{anchor}-h"><div class="sec-head">'
        f'<h2 id="{anchor}-h"><span class="an-num">{num}</span>{_e(title)}</h2>'
        f'<p class="muted small">{_e(note)}</p></div>{body}</section>'
    )


def view_analysis(c: ReportContext) -> str:
    a = c.analysis
    head = f'<div class="eyebrow">ASAGO run report \u00b7 Analysis</div><h1>{_e(c.target)}</h1>'
    if not a:
        body = _empty_state(
            "No map or analyse output in this bundle",
            'This bundle has no <span class="mono">01-risks/</span> or <span class="mono">02-analysis/</span> '
            "output, so the policy risk funnel and the STPA model cannot be shown. The other views are unaffected.",
        )
        return (
            f'\n<section class="view" id="view-analysis" aria-label="Analysis view">'
            f'<header class="a-hero"><div class="wrap">{head}{_stop_banner(c)}</div></header>'
            f'<div class="wrap"><section class="a-sec">{body}</section>{_footer(c)}</div></section>'
        )
    sc = scope(a)
    purpose = f'<p class="lede">{_e(sc.get("purpose"))}</p>' if sc.get("purpose") else ""
    system = (
        f'<p class="small"><b>System:</b> {_e(sc.get("system"))}</p>' if sc.get("system") else ""
    )
    props = "; ".join(str(p).rstrip(" .;") for p in _list(sc.get("properties")))
    props_html = f'<p class="small"><b>Properties:</b> {_e(props)}</p>' if props else ""
    oos = out_of_scope_html(a)
    scope_card = (
        f'<div class="card an-scope"><div class="an-scope-main">{system}{props_html}'
        f"{'<h4>Out of scope</h4>' + oos if oos else ''}</div>"
        f'<div class="an-scope-obs"><h4>Observability mix</h4>{obs_bar(a)}'
        '<p class="small muted">Evidence kind says what a test must observe to check each safety '
        "requirement; observation role says whether that evidence is the source of the fact or a proxy for it.</p></div></div>"
    )
    has_stpa = a.get("has_stpa")
    num = iter(range(1, 10))
    sections = [
        _sec(
            next(num),
            "an-losses",
            "Losses, hazards and system constraints",
            "Each loss with the hazards (system vulnerabilities) that lead to it and the constraints that address them.",
            '<div class="card an-card">'
            + losses_table(a)
            + "</div>"
            + rules_table_drawer(c.model.get("operational_rules")),
        )
        if has_stpa
        else "",
        f'<section class="a-sec">{_control_structure(a)}</section>' if has_stpa else "",
        _sec(
            next(num),
            "an-ucas",
            "Unsafe control actions",
            "Filter by control action or UCA type. Published scenarios open in the Workbench.",
            _ucas(a),
        )
        if has_stpa
        else "",
        _sec(
            next(num),
            "an-reqs",
            "Safety requirements",
            "Filter by evidence kind, the structural signal for whether a test can observe the requirement.",
            _requirements(a),
        )
        if has_stpa
        else "",
        _sec(
            next(num),
            "an-ledger",
            "Policy risk disposition ledger",
            "One disposition per policy risk. Untested and outside-boundary risks stay out of the way until you select them.",
            policy_sections_drawer(c.model.get("policy_sections")) + _ledger(a),
        ),
        f'<section class="a-sec">{_diagnostics(a)}</section>' if has_stpa else "",
    ]
    return f"""
<section class="view" id="view-analysis" aria-label="Analysis view">
  <header class="a-hero">
    <div class="wrap">
      {head}{status_pills(a)}{purpose}
      {_stop_banner(c)}{gate_banner(a)}
      {_strip(a)}
    </div>
  </header>
  <div class="wrap">
    <section class="a-sec">{scope_card}</section>
    {"".join(sections)}
    {_footer(c)}
  </div>
</section>"""
