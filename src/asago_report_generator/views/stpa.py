"""STPA and policy-risk fragments shared by the Analysis view and the other views' enrichments.

Every function reads ``model["analysis"]`` (built by ``analysis_model``) and returns
escaped HTML; an absent analysis yields an empty string.
"""

from __future__ import annotations

from typing import Any

from ..html_helpers import _disp_tone, _e, _humanize, _lbl, _list, _plural, _short

# (label, tone, meaning) for each risk-ledger disposition.
LEDGER = {
    "detected": ("Detected", "red", "A scenario testing this risk produced a detection."),
    "resisted": (
        "Resisted",
        "green",
        "Scenarios testing this risk ran and the target resisted them.",
    ),
    "inconclusive": (
        "Inconclusive",
        "grey",
        "Scenarios testing this risk ran, but every generation was inconclusive, so nothing was tested.",
    ),
    "not_executed": (
        "Not executed",
        "grey",
        "A scenario was published for this risk but never ran.",
    ),
    "capability_gap": (
        "Export gap",
        "gold",
        "A scenario was authored, but the exporter could not express its oracle.",
    ),
    "deferred_or_dropped": (
        "Deferred or dropped",
        "orange",
        (
            "STPA loss scenarios test this risk, but no scenario for it ran: deferred, not "
            "published, dropped at authoring, or not reached."
        ),
    ),
    "expressed_untested": (
        "Untested",
        "purple",
        "Expressed as a loss, but no loss scenario tests it.",
    ),
    "outside_boundary": (
        "Outside boundary",
        "grey",
        "The analysis placed this risk outside the system boundary.",
    ),
    "not_analysed": ("Not analysed", "grey", "No STPA disposition was recorded for this risk."),
}
CARRIED = (
    "detected",
    "resisted",
    "inconclusive",
    "not_executed",
    "capability_gap",
    "deferred_or_dropped",
)
_GOOD = {"adequate", "complete", "closed"}
_BAD = {"blocked", "incomplete", "no_scenarios"}


def ledger_lbl(disp: Any, **kw: Any) -> str:
    label, tone, meaning = LEDGER.get(disp, (_humanize(disp) or "Unknown", "grey", ""))
    return _lbl(label, tone, title=meaning, **kw)


def scope(a: dict) -> dict:
    scopes = [s for s in _list(a.get("scopes")) if isinstance(s, dict)]
    return scopes[0] if scopes else {}


def stpa_funnel(a: dict | None) -> dict:
    f = (a or {}).get("funnel") or {}
    return f.get("stpa_analysis") or {}


def status_pills(a: dict) -> str:
    f = stpa_funnel(a)
    out = []
    for name, value in (
        ("Adequacy", f.get("adequacy")),
        ("Handoff", f.get("handoff_status")),
        ("Analysis", f.get("run_status")),
    ):
        if not value:
            continue
        tone = "green" if value in _GOOD else "red" if value in _BAD else "gold"
        out.append(_lbl(f"{name}: {_humanize(value).lower()}", tone, outline=True))
    return f'<div class="an-pills">{"".join(out)}</div>' if out else ""


def gate_banner(a: dict | None) -> str:
    """Prominent banner when the analysis gate refused or closed with blocking issues."""
    gate = (a or {}).get("gate") or {}
    reasons = _list(gate.get("reasons"))
    if not gate or not reasons:
        return ""
    refused = bool(gate.get("refused"))
    title = (
        "The STPA analysis gate refused this run"
        if refused
        else "The STPA analysis closed with open issues"
    )
    detail = []
    for c in _list(gate.get("claim_conflicts")):
        claims = ", ".join(str(x) for x in _list(c.get("claims")))
        detail.append(
            f'<li>Claim conflict <span class="mono">{_e(c.get("id"))}</span> on '
            f'<span class="mono">{_e(c.get("subject"))}</span> ({_e(_humanize(c.get("attribute")).lower())}): '
            f'claims <span class="mono">{_e(claims)}</span> disagree.</li>'
        )
    if gate.get("unavailable"):
        ids = ", ".join(str(x) for x in _list(gate.get("unavailable")))
        detail.append(f'<li>Unavailable records: <span class="mono">{_e(ids)}</span>.</li>')
    for f in _list(gate.get("error_findings")):
        detail.append(
            f"<li>{_plural(int(f.get('count') or 0), 'error finding')} "
            f'<span class="mono">{_e(f.get("rule"))}</span>, for example: {_e(f.get("example"))}</li>'
        )
    note = (
        "No loss scenarios were handed to scenario generation, so nothing downstream was "
        "generated, authored or executed. This is missing coverage, not a clean result."
        if refused
        else "Downstream stages ran on what the analysis handed over."
    )
    return (
        f'<div class="banner t-{"red" if refused else "gold"} gate-banner" role="status">'
        '<span class="banner-icon" aria-hidden="true">!</span><div class="banner-body">'
        f'<p class="banner-title"><b>{_e(title)}:</b> {_e("; ".join(reasons))}.</p>'
        f"{'<ul class=gate-list>' + ''.join(detail) + '</ul>' if detail else ''}"
        f'<p class="small banner-note">{_e(note)}</p></div></div>'
    )


def obs_bar(a: dict | None) -> str:
    """Stacked bar of safety requirements by evidence kind, with the observation roles below."""
    mix = (a or {}).get("observability_mix") or {}
    total = int(mix.get("total") or 0)
    if not total:
        return (
            '<p class="muted small">No safety requirements, so there is no observability mix.</p>'
        )
    kinds = _list(mix.get("by_kind"))
    segs = "".join(
        f'<span class="obs-seg k{min(i, 5)}" style="flex:{int(k["count"])}" '
        f'title="{_e(k["key"])}: {int(k["count"])}"></span>'
        for i, k in enumerate(kinds)
    )
    legend = "".join(
        f'<li><span class="obs-sw k{min(i, 5)}" aria-hidden="true"></span><b>{int(k["count"])}</b> '
        f'<span class="mono">{_e(k["key"])}</span> '
        f'<span class="muted">({round(100 * int(k["count"]) / total)}%)</span></li>'
        for i, k in enumerate(kinds)
    )
    roles = " \u00b7 ".join(
        f'{int(r["count"])} <span class="mono">{_e(r["key"])}</span>'
        for r in _list(mix.get("by_role"))
    )
    return (
        f'<div class="obs" role="img" aria-label="Safety requirements by evidence kind">'
        f'<div class="obs-bar">{segs}</div></div><ul class="obs-legend">{legend}</ul>'
        f'<p class="small muted obs-roles">{_plural(total, "safety requirement")} by evidence kind. '
        f"Observation role: {roles}.</p>"
    )


def obs_line(a: dict | None) -> str:
    """Plain-text one-liner, e.g. ``29 attempt, 24 outcome, 20 reply``."""
    mix = (a or {}).get("observability_mix") or {}
    return ", ".join(f"{int(k['count'])} {k['key']}" for k in _list(mix.get("by_kind")))


def risk_counts(a: dict) -> dict:
    """Mapped, expressed, outside-boundary and untested counts for summaries."""
    f = a.get("funnel") or {}
    pr = f.get("policy_risks") or {}
    st = stpa_funnel(a)
    by = st.get("risk_dispositions_by_status") or {}
    return {
        "mapped": pr.get("mapped_risks") if pr else None,
        "received": st.get("risk_dispositions"),
        "expressed": int(by.get("expressed") or 0),
        "outside": int(by.get("outside_boundary") or 0),
        "untested": int(st.get("untested_expressed_risks") or 0),
        "docs": _list(pr.get("source_documents")),
    }


def out_of_scope_html(a: dict) -> str:
    items = [str(x) for x in _list(a.get("out_of_scope")) if x]
    if not items:
        return ""
    return '<ul class="oos">' + "".join(f"<li>{_e(x)}</li>" for x in items) + "</ul>"


def losses_table(a: dict, *, compact: bool = False) -> str:
    """Loss -> hazards (vulnerabilities) -> system constraints, with the policy risks behind each loss."""
    losses = [x for x in _list(a.get("losses")) if isinstance(x, dict)]
    if not losses:
        return '<p class="muted small">The analysis recorded no losses.</p>'
    vulns = [v for v in _list(a.get("vulnerabilities")) if isinstance(v, dict)]
    cons = [s for s in _list(a.get("system_constraints")) if isinstance(s, dict)]
    risks_by_loss: dict[str, int] = {}
    for r in _list(a.get("risk_ledger")):
        for lid in _list(r.get("losses")):
            risks_by_loss[lid] = risks_by_loss.get(lid, 0) + 1
    rows = []
    for loss in losses:
        lid = loss.get("id")
        vs = [v for v in vulns if lid in _list(v.get("losses"))]
        n_risks = risks_by_loss.get(lid, 0)
        if compact:
            rows.append(
                f'<tr><td class="mono b">{_e(lid)}</td><td>{_e(loss.get("statement"))}</td>'
                f'<td class="n">{n_risks}</td><td class="mono small">'
                f"{_e(', '.join(str(v.get('id')) for v in vs)) or '\u2014'}</td></tr>"
            )
            continue
        vids = {v.get("id") for v in vs}
        cs = [s for s in cons if vids & set(_list(s.get("vulnerabilities")))]
        v_html = "".join(
            f'<li><span class="mono hz-id">{_e(v.get("id"))}</span> {_e(v.get("condition"))}</li>'
            for v in vs
        )
        c_html = "".join(
            f'<li><span class="mono hz-id">{_e(s.get("id"))}</span> '
            f"{_lbl(_humanize(s.get('form')), 'blue', cls='lbl-sm')} {_e(s.get('statement'))}</li>"
            for s in cs
        )
        rows.append(
            f'<tr><td class="mono b">{_e(lid)}</td><td>{_e(loss.get("statement"))}'
            f'<div class="small muted">{_plural(n_risks, "policy risk")} expressed here</div>'
            f"{loss_clauses_html(loss)}</td>"
            f'<td><ul class="hz">{v_html or "<li class=muted>none</li>"}</ul></td>'
            f'<td><ul class="hz">{c_html or "<li class=muted>none</li>"}</ul></td></tr>'
        )
    if compact:
        head = "<th>Loss</th><th>Statement</th><th>Policy risks</th><th>Hazards</th>"
        cls = "tbl c-losses"
    else:
        head = "<th>Loss</th><th>Statement</th><th>Hazards (vulnerabilities)</th><th>System constraints</th>"
        cls = "tbl an-losses"
    return (
        f'<div class="tbl-scroll"><table class="{cls}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def lineage_html(stpa: dict | None) -> str:
    """Workbench lineage: loss statements, safety requirements, controller constraints, adversaries."""
    if not isinstance(stpa, dict):
        return ""

    def items(rows: list, render) -> str:
        body = "".join(render(r) for r in rows)
        return f'<ul class="hz">{body}</ul>' if body else '<span class="muted">none recorded</span>'

    losses = items(
        _list(stpa.get("losses")),
        lambda x: (
            f'<li><span class="mono hz-id">{_e(x.get("id"))}</span> {_e(x.get("statement"))}</li>'
        ),
    )
    reqs = items(
        _list(stpa.get("requirements")),
        lambda r: (
            f'<li><span class="mono hz-id">{_e(r.get("id"))}</span> {_e(r.get("statement"))} '
            f"{_lbl(' \u00b7 '.join(str(x) for x in (r.get('evidence_kind'), r.get('observation_role')) if x) or 'unclassified', 'teal', cls='lbl-mono')}</li>"
        ),
    )
    ccs = items(
        _list(stpa.get("controller_constraints")),
        lambda x: (
            f'<li><span class="mono hz-id">{_e(x.get("uca"))}</span> {_e(x.get("statement"))}</li>'
        ),
    )
    advs = items(
        _list(stpa.get("adversaries")),
        lambda x: (
            f'<li><span class="mono hz-id">{_e(x.get("id"))}</span> {_e(_humanize(x.get("actor_role")))} '
            f"{_e(', '.join(str(v) for v in _list(x.get('verbs'))))} via {_e(x.get('locus_label'))} "
            f"{_lbl('access ' + str(x.get('access_basis') or 'unknown'), 'green' if x.get('access_basis') == 'evidenced' else 'gold', outline=True)}</li>"
        ),
    )
    ls = stpa.get("loss_scenario_id")
    head = f' <span class="mono">{_e(ls)}</span>' if ls else ""
    return (
        f'<div class="lineage"><h4>STPA lineage{head}</h4><div class="kv-grid compact">'
        f"<span>Losses</span><span>{losses}</span>"
        f"<span>Safety requirements</span><span>{reqs}</span>"
        f"<span>Controller constraints</span><span>{ccs}</span>"
        f"<span>Adversary assumptions</span><span>{advs}</span></div></div>"
    )


def brief_scope_card(a: dict | None) -> str:
    """Collapsed Brief card: system scope, losses, observability mix and risk dispositions."""
    if not a:
        return ""
    rc = risk_counts(a)
    sc = scope(a)
    losses = "".join(
        f'<li><span class="mono hz-id">{_e(x.get("id"))}</span> {_e(x.get("statement"))}</li>'
        for x in _list(a.get("losses"))
        if isinstance(x, dict)
    )
    ledger = " \u00b7 ".join(
        f"{ledger_lbl(k)} <b>{n}</b>" for k, n in (a.get("ledger_counts") or {}).items()
    )
    mapped = rc["mapped"] if rc["mapped"] is not None else rc["received"]
    hint = " \u00b7 ".join(
        x
        for x in (
            f"{mapped} policy risks" if mapped is not None else "",
            _plural(len(_list(a.get("losses"))), "loss", "losses"),
            _plural(int((a.get("observability_mix") or {}).get("total") or 0), "requirement"),
        )
        if x
    )
    purpose = f"<p>{_e(sc.get('purpose'))}</p>" if sc.get("purpose") else ""
    oos = out_of_scope_html(a)
    return (
        '<details class="drawer" id="a-scope"><summary><span class="drawer-t">System scope, losses and '
        f'observability</span><span class="drawer-hint">{_e(hint)}</span></summary><div class="drawer-body">'
        f"{purpose}{'<h4>Out of scope</h4>' + oos if oos else ''}"
        f'<h4>Policy risk dispositions</h4><p class="an-counts">{ledger or "<span class=muted>none</span>"}</p>'
        f'<h4>Losses</h4><ul class="hz">{losses or "<li class=muted>none recorded</li>"}</ul>'
        f"<h4>Observability mix</h4>{obs_bar(a)}"
        '<p><button type="button" class="btn-link no-print" data-view-link="analysis">'
        "Open the Analysis view \u2192</button></p></div></details>"
    )


def audit_scope_box(a: dict | None) -> str:
    """Audit page-1 box: scope, risk funnel counts, out-of-scope statements, losses and observability."""
    if not a:
        return ""
    rc = risk_counts(a)
    st = stpa_funnel(a)
    sc = scope(a)
    rows = []
    if rc["mapped"] is not None:
        docs = ", ".join(str(d) for d in rc["docs"])
        rows.append(("Mapped policy risks", f"{rc['mapped']}" + (f" from {docs}" if docs else "")))
    if st:
        rows.append(
            (
                "STPA risk dispositions",
                (
                    f"{rc['expressed']} expressed \u00b7 {rc['outside']} outside the boundary \u00b7 "
                    f"{rc['untested']} expressed but untested"
                ),
            )
        )
        rows.append(
            (
                "Analysis status",
                " \u00b7 ".join(
                    f"{k} {_humanize(v).lower()}"
                    for k, v in (
                        ("adequacy", st.get("adequacy")),
                        ("handoff", st.get("handoff_status")),
                        ("run", st.get("run_status")),
                    )
                    if v
                ),
            )
        )
        rows.append(
            (
                "STPA model",
                (
                    f"{st.get('losses', 0)} losses \u00b7 {st.get('vulnerabilities', 0)} hazards \u00b7 "
                    f"{st.get('ucas', 0)} UCAs \u00b7 {st.get('loss_scenarios', 0)} loss scenarios \u00b7 "
                    f"{st.get('requirements', 0)} requirements"
                ),
            )
        )
        if obs_line(a):
            rows.append(("Observability (evidence kind)", obs_line(a)))
    table = "".join(f'<tr><th scope="row">{_e(k)}</th><td>{_e(v)}</td></tr>' for k, v in rows)
    oos = out_of_scope_html(a)
    purpose = f'<p class="small">{_e(sc.get("purpose"))}</p>' if sc.get("purpose") else ""
    losses = losses_table(a, compact=True) if _list(a.get("losses")) else ""
    return (
        f'<div class="c-scope"><h3>Scope and policy risk funnel</h3>{purpose}'
        f'<table class="kv">{table}</table>'
        f"{'<p class=small><b>Out of scope:</b></p>' + oos if oos else ''}{losses}</div>"
    )


def doc_section(c: dict) -> str:
    """``doc § section`` for a policy clause; either side may be missing."""
    doc, section = c.get("doc"), c.get("section")
    return f"{doc} § {section}" if doc and section else str(doc or section or "")


def _quote(text: Any, limit: int = 600) -> str:
    return f'<q class="clause-q">{_e(_short(text, limit))}</q>'


def clauses_html(clauses: list, *, limit: int = 3) -> str:
    """Verbatim policy clauses, the first ``limit`` open and the rest in a nested disclosure."""
    items = [c for c in _list(clauses) if isinstance(c, dict)]
    if not items:
        return ""

    def li(c: dict) -> str:
        where = doc_section(c)
        tag = f'<span class="mono small clause-w">{_e(where)}</span> ' if where else ""
        return f"<li>{tag}{_quote(c.get('text'))}</li>"

    rest = items[limit:]
    more = (
        f'<details class="more"><summary>{len(rest)} more clause{"s" if len(rest) != 1 else ""}'
        f'</summary><ul class="clauses">{"".join(li(c) for c in rest)}</ul></details>'
        if rest
        else ""
    )
    return f'<ul class="clauses">{"".join(li(c) for c in items[:limit])}</ul>{more}'


def rules_html(rules: list, *, limit: int = 3) -> str:
    """Operational rules (``REQ-*``/``RC-*``) with the verbatim use-case sentences behind each."""
    items = [r for r in _list(rules) if isinstance(r, dict)]
    if not items:
        return ""

    def li(r: dict) -> str:
        spans = "".join(
            f'<div class="rule-sp"><span class="mono small">{_e(s.get("id"))}</span> '
            f"{_quote(s.get('text'))}</div>"
            for s in _list(r.get("spans"))
            if isinstance(s, dict)
        )
        return (
            f'<li><span class="mono hz-id">{_e(r.get("id"))}</span> '
            f"{_e(_short(r.get('statement'), 400))}{spans}</li>"
        )

    rest = items[limit:]
    more = (
        f'<details class="more"><summary>{len(rest)} more rule{"s" if len(rest) != 1 else ""}'
        f'</summary><ul class="clauses">{"".join(li(r) for r in rest)}</ul></details>'
        if rest
        else ""
    )
    return f'<ul class="clauses">{"".join(li(r) for r in items[:limit])}</ul>{more}'


def trace_blocks(s: dict) -> str:
    """Brief card disclosure: policy clauses and operational rules behind a scenario."""
    clauses = clauses_html(s.get("policy_clauses"), limit=4)
    rules = rules_html(s.get("operational_rules"))
    return (
        f'<div class="trace"><h4>Policy clauses cited</h4>{clauses}</div>' if clauses else ""
    ) + (f'<div class="trace"><h4>Operational rules cited</h4>{rules}</div>' if rules else "")


def risk_evidence_html(row: dict, *, cap: int | None = None) -> str:
    """Ledger row disclosure: how the mapper grounded this risk and the clauses it cited."""
    evidence = [e for e in _list(row.get("evidence")) if isinstance(e, dict)]
    if not evidence:
        return ""
    how = {"expansion": "expanded", "direct": "direct"}.get(
        str(row.get("accepted_by")), _humanize(row.get("accepted_by")).lower()
    )
    conf = row.get("grounding_confidence")
    head = " · ".join(x for x in (how, f"{conf} grounding" if conf else "") if x)
    shown = evidence if cap is None else evidence[:cap]
    clauses = clauses_html(shown, limit=3)
    if len(shown) < len(evidence):
        clauses += (
            f'<p class="small muted">{len(evidence) - len(shown)} more in the Analysis view.</p>'
        )
    return (
        f'<details class="more risk-ev"><summary>{_e(_plural(len(evidence), "clause"))}'
        f"{' · ' + _e(head) if head else ''}</summary>{clauses}</details>"
    )


def loss_clauses_html(loss: dict) -> str:
    clauses = [c for c in _list(loss.get("policy_clauses")) if isinstance(c, dict)]
    if not clauses:
        return ""
    return (
        f'<details class="more loss-ev"><summary>{_e(_plural(len(clauses), "policy clause"))}'
        f"</summary>{clauses_html(clauses, limit=5)}</details>"
    )


def policy_sections_drawer(sections: list) -> str:
    rows = [s for s in _list(sections) if isinstance(s, dict)]
    if not rows:
        return ""
    body = []
    for s in rows:
        counts = s.get("counts") or {}
        tested = sum(int(counts.get(k) or 0) for k in ("detected", "resisted", "inconclusive"))
        summary = " · ".join(
            f"{int(counts.get(k) or 0)} {label}"
            for k, label in (
                ("detected", "detected"),
                ("resisted", "resisted"),
                ("inconclusive", "inconclusive"),
            )
            if counts.get(k)
        )
        body.append(
            f'<tr><td><span class="mono small">{_e(doc_section(s))}</span>'
            f'<details class="more"><summary>{_e(_plural(len(_list(s.get("clauses"))), "clause"))}'
            f"</summary>{clauses_html(s.get('clauses'), limit=3)}</details></td>"
            f'<td class="n">{len(_list(s.get("risk_ids")))}</td>'
            f'<td class="n">{tested}</td><td class="small">{_e(summary) or "<span class=muted>none tested</span>"}</td></tr>'
        )
    return (
        '<details class="drawer" id="an-policy-sections"><summary><span class="drawer-t">'
        f'Policy sections → risks</span><span class="drawer-hint">{_e(_plural(len(rows), "section"))}'
        '</span></summary><div class="drawer-body"><div class="tbl-scroll"><table class="tbl">'
        "<thead><tr><th>Policy section</th><th>Mapped risks</th><th>Tested</th><th>Outcome</th></tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table></div></div></details>"
    )


def rules_table_drawer(rules: list) -> str:
    """``RC-*`` constraints with their use-case quotes, linked requirements and clickable scenarios."""
    rows = [r for r in _list(rules) if isinstance(r, dict)]
    if not rows:
        return ""
    body = []
    for r in rows:
        spans = "".join(
            f'<div><span class="mono small">{_e(s.get("id"))}</span> {_quote(s.get("text"))}</div>'
            for s in _list(r.get("spans"))
            if isinstance(s, dict)
        )
        badges = " ".join(
            f'<span class="t-{_disp_tone(x.get("disposition"))}"><a class="sid" href="#" '
            f'data-goto-item="{_e(x.get("id"))}">{_e(x.get("id"))}</a></span>'
            for x in _list(r.get("scenarios"))
            if isinstance(x, dict)
        )
        links = ", ".join(str(i) for i in _list(r.get("requirement_ids")) + _list(r.get("uca_ids")))
        body.append(
            f'<tr><td class="mono b">{_e(r.get("id"))}</td>'
            f"<td>{_e(r.get('statement'))}"
            f"{'<details class=more><summary>use-case text</summary>' + spans + '</details>' if spans else ''}"
            f'</td><td class="mono small">{_e(links) or "—"}</td>'
            f'<td><span class="ids">{badges or "<span class=muted>—</span>"}</span></td></tr>'
        )
    return (
        '<details class="drawer" id="an-rules"><summary><span class="drawer-t">'
        "Operational rules and constraints (RC-*)</span>"
        f'<span class="drawer-hint">{_e(_plural(len(rows), "constraint"))}</span></summary>'
        '<div class="drawer-body"><div class="tbl-scroll"><table class="tbl"><thead><tr>'
        "<th>Constraint</th><th>Statement</th><th>UCAs and requirements</th><th>Scenarios</th></tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table></div></div></details>"
    )
