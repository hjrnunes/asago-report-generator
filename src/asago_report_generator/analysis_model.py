"""Interpret the policy-mapping and STPA-analysis envelopes into ``model["analysis"]``.

Pure functions over plain data: the slim envelopes the loader projected from
``01-risks`` and ``02-analysis``, joined with the downstream risk matrix and
scenarios. A bundle without either envelope interprets to ``None``.
"""

from __future__ import annotations

from collections import Counter

# One top-level disposition per mapped policy risk, most informative first.
LEDGER_DISPOSITIONS = (
    "detected",
    "resisted",
    "inconclusive",
    "not_executed",
    "capability_gap",
    "deferred_or_dropped",
    "expressed_untested",
    "outside_boundary",
    "not_analysed",
)
_DOWNSTREAM = {
    "detected": ("detected",),
    "resisted": ("resisted",),
    "inconclusive": ("inconclusive",),
    "not_executed": ("not_executed", "export_error"),
    "capability_gap": ("capability_gap",),
    "deferred_or_dropped": ("authoring_dropped", "analytical_only", "deferred", "not_published"),
}
_HANDOFF_BUCKETS = (
    "agent_testable_scenarios",
    "downstream_fault_scenarios",
    "bypass_scenarios",
    "open",
    "not_applicable",
    "ineligible",
)


def _payload(envelopes, key):
    env = envelopes.get(key) if isinstance(envelopes, dict) else None
    payload = env.get("payload") if isinstance(env, dict) else None
    return payload if isinstance(payload, dict) else None


def _recs(payload, key):
    items = payload.get(key)
    return [r for r in items if isinstance(r, dict)] if isinstance(items, list) else []


def _ids(value):
    return [str(v) for v in value if v] if isinstance(value, list) else []


def _ls_id(scenario):
    """The STPA loss scenario behind a published scenario: branch ``LS-4#2`` -> ``LS-4``."""
    branch = str(scenario.get("branch_id") or "")
    return branch.split("#", 1)[0] or None


def _stpa_records(stpa, scenarios):
    """STPA records with the cross-references the views show already resolved."""
    published = {}
    for s in scenarios:
        ls = _ls_id(s)
        if ls:
            published.setdefault(ls, []).append(s.get("scenario_id"))
    ls_by_uca = {}
    for ls in _recs(stpa, "loss_scenarios"):
        for uca in _ids(ls.get("ucas")):
            ls_by_uca.setdefault(uca, []).append(ls.get("id"))
    actors = {a.get("id"): a for a in _recs(stpa, "actors")}
    entities = {e.get("id"): e.get("name") for e in _recs(stpa, "entities")}
    flows = {f.get("id"): f for f in _recs(stpa, "information_flows")}

    def end(f, side):
        return entities.get(f.get(side)) or f.get(side) or "unknown " + side

    def locus_label(locus):
        f = flows.get(locus)
        if f:
            item = f.get("item_label") or f.get("item_id")
            return f"{item}: {end(f, 'source')} \u2192 {end(f, 'sink')}"
        return entities.get(locus) or locus

    def scenario_ids(ls_ids):
        return [sid for ls in ls_ids for sid in published.get(ls, [])]

    return {
        "scopes": _recs(stpa, "scopes"),
        "stakeholders": _recs(stpa, "stakeholders"),
        "losses": _recs(stpa, "losses"),
        "vulnerabilities": _recs(stpa, "vulnerabilities"),
        "system_constraints": _recs(stpa, "system_constraints"),
        "entities": _recs(stpa, "entities"),
        "control_actions": _recs(stpa, "control_actions"),
        "information_flows": [
            {
                **f,
                "source_name": end(f, "source"),
                "sink_name": end(f, "sink"),
            }
            for f in _recs(stpa, "information_flows")
        ],
        "adversary_assumptions": [
            {
                **a,
                "actor_role": (actors.get(a.get("actor")) or {}).get("role"),
                "locus_label": locus_label(a.get("locus")),
            }
            for a in _recs(stpa, "adversary_assumptions")
        ],
        "ucas": [
            {
                **u,
                "loss_scenarios": ls_by_uca.get(u.get("id"), []),
                "scenario_ids": scenario_ids(ls_by_uca.get(u.get("id"), [])),
            }
            for u in _recs(stpa, "ucas")
        ],
        "requirements": [
            {**r, "scenario_ids": scenario_ids(_ids(r.get("loss_scenarios")))}
            for r in _recs(stpa, "requirements")
        ],
        "loss_scenarios": _recs(stpa, "loss_scenarios"),
    }


def _observability_mix(requirements):
    cells = Counter(
        (r.get("evidence_kind") or "unclassified", r.get("observation_role") or "none")
        for r in requirements
    )
    by_kind = Counter(r.get("evidence_kind") or "unclassified" for r in requirements)
    by_role = Counter(r.get("observation_role") or "none" for r in requirements)

    def ranked(counter):
        return [
            {"key": k, "count": n}
            for k, n in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

    return {
        "total": len(requirements),
        "by_kind": ranked(by_kind),
        "by_role": ranked(by_role),
        "cells": [
            {"evidence_kind": k, "observation_role": r, "count": n}
            for (k, r), n in sorted(cells.items())
        ],
    }


def _ledger_disposition(counts, status, summary, analysed):
    for disp in _DOWNSTREAM:
        if counts[disp]:
            return disp
    if status == "outside_boundary":
        return "outside_boundary"
    if not analysed or (status is None and summary is None):
        return "not_analysed"
    if summary is not None and summary.get("untested"):
        return "expressed_untested"
    return "deferred_or_dropped"


def _risk_ledger(policy, stpa, risk_matrix):
    names = {r.get("risk_id"): r for r in _recs(policy or {}, "risks")}
    disps = {d.get("risk"): d for d in _recs(stpa or {}, "risk_dispositions")}
    summary = {s.get("risk"): s for s in _recs(stpa or {}, "risk_summary")}
    matrix = {
        str(r.get("risk")): r for r in risk_matrix or [] if isinstance(r, dict) and r.get("risk")
    }
    order = list(dict.fromkeys(k for k in [*names, *disps, *summary, *matrix] if k))
    rows = []
    for rid in order:
        row, disp, summ = matrix.get(rid) or {}, disps.get(rid) or {}, summary.get(rid)
        counts = Counter(
            {k: sum(int(row.get(x) or 0) for x in keys) for k, keys in _DOWNSTREAM.items()}
        )
        status = disp.get("status")
        rows.append(
            {
                "risk": rid,
                "risk_name": (names.get(rid) or {}).get("risk_name"),
                "taxonomy": (names.get(rid) or {}).get("taxonomy"),
                "mapped": rid in names,
                "analysis_status": status,
                "reason": disp.get("reason"),
                "losses": _ids(disp.get("losses")),
                "tested_by_count": (summ or {}).get("tested_by_count", 0),
                "motivated_by_count": (summ or {}).get("motivated_by_count", 0),
                "untested": bool((summ or {}).get("untested")),
                "downstream": {k: counts[k] for k in _DOWNSTREAM},
                "scenario_ids": list(row.get("scenario_ids") or []),
                "disposition": _ledger_disposition(counts, status, summ, stpa is not None),
            }
        )
    rank = {d: i for i, d in enumerate(LEDGER_DISPOSITIONS)}
    rows.sort(key=lambda r: (rank[r["disposition"]], r["risk"]))
    return rows


def _gate(stpa):
    run = stpa.get("run") if isinstance(stpa.get("run"), dict) else {}
    handoff = stpa.get("handoff") if isinstance(stpa.get("handoff"), dict) else {}
    adequacy, handoff_status = run.get("adequacy"), handoff.get("status")
    conflicts = _recs(stpa, "claim_conflicts")
    unavailable = _ids(stpa.get("unavailable"))
    reasons = []
    if adequacy and adequacy != "adequate":
        reasons.append(f"adequacy is {adequacy}")
    if handoff_status == "blocked":
        reasons.append("the scenario handoff is blocked")
    if run.get("budget_exhausted"):
        reasons.append("the analysis budget was exhausted")
    if conflicts:
        reasons.append(f"{len(conflicts)} claim conflict{'s' if len(conflicts) != 1 else ''}")
    if unavailable:
        reasons.append(
            f"{len(unavailable)} record{'s' if len(unavailable) != 1 else ''} unavailable"
        )
    findings = _recs(stpa, "findings_by_rule")
    return {
        "refused": bool((adequacy and adequacy != "adequate") or handoff_status == "blocked"),
        "adequacy": adequacy,
        "handoff_status": handoff_status,
        "run_status": run.get("status"),
        "reasons": reasons,
        "claim_conflicts": conflicts,
        "unavailable": unavailable,
        "error_findings": [f for f in findings if f.get("severity") == "error"],
        "findings_by_rule": findings,
    }


def _funnel(policy, stpa, records, ledger):
    out = {"policy_risks": None, "stpa_analysis": None}
    if policy is not None:
        out["policy_risks"] = {
            "mapped_risks": len(_recs(policy, "risks")),
            "source_documents": _ids(policy.get("source_documents")),
            "model": policy.get("model"),
            "retrieval_stats": policy.get("retrieval_stats") or {},
        }
    if stpa is not None:
        run = stpa.get("run") if isinstance(stpa.get("run"), dict) else {}
        handoff = stpa.get("handoff") if isinstance(stpa.get("handoff"), dict) else {}
        counts = handoff.get("counts") if isinstance(handoff.get("counts"), dict) else {}
        by_status = Counter(d.get("status") or "unknown" for d in _recs(stpa, "risk_dispositions"))
        entities = records["entities"]
        out["stpa_analysis"] = {
            "adequacy": run.get("adequacy"),
            "run_status": run.get("status"),
            "handoff_status": handoff.get("status"),
            "risk_dispositions": sum(by_status.values()),
            "risk_dispositions_by_status": dict(sorted(by_status.items())),
            "untested_expressed_risks": sum(
                1 for r in ledger if r["analysis_status"] == "expressed" and r["untested"]
            ),
            "losses": len(records["losses"]),
            "vulnerabilities": len(records["vulnerabilities"]),
            "system_constraints": len(records["system_constraints"]),
            "entities": len(entities),
            "entities_in_boundary": sum(1 for e in entities if e.get("in_boundary")),
            "control_actions": len(records["control_actions"]),
            "information_flows": len(records["information_flows"]),
            "adversary_assumptions": len(records["adversary_assumptions"]),
            "ucas": len(records["ucas"]),
            "loss_scenarios": len(records["loss_scenarios"]),
            "requirements": len(records["requirements"]),
            "handoff_counts": {k: int(counts.get(k) or 0) for k in _HANDOFF_BUCKETS},
            "requests": run.get("requests"),
            "input_tokens": run.get("input_tokens"),
            "output_tokens": run.get("output_tokens"),
        }
    return out


def interpret_analysis(envelopes, risk_matrix, scenarios):
    """``model["analysis"]`` from the envelopes, or ``None`` when neither stage left output."""
    policy = _payload(envelopes, "policy_risks")
    stpa = _payload(envelopes, "stpa_analysis")
    if policy is None and stpa is None:
        return None
    records = _stpa_records(stpa or {}, scenarios)
    ledger = _risk_ledger(policy, stpa, risk_matrix)
    return {
        "has_policy_risks": policy is not None,
        "has_stpa": stpa is not None,
        "funnel": _funnel(policy, stpa, records, ledger),
        "out_of_scope": _ids((stpa or {}).get("out_of_scope")),
        "gate": _gate(stpa) if stpa is not None else None,
        "observability_mix": _observability_mix(records["requirements"]),
        "risk_ledger": ledger,
        "ledger_counts": {
            d: n
            for d in LEDGER_DISPOSITIONS
            if (n := sum(1 for r in ledger if r["disposition"] == d))
        },
        **records,
    }


def scenario_lineage(scenario, analysis):
    """STPA context for one published scenario: losses, requirements, constraints, adversaries."""
    if not analysis or not analysis.get("has_stpa"):
        return None
    ls = _ls_id(scenario)
    rec = next((x for x in analysis.get("loss_scenarios") or [] if ls and x.get("id") == ls), {})
    losses = {x.get("id"): x for x in analysis.get("losses") or []}
    ucas = [u for u in analysis.get("ucas") or [] if u.get("id") in _ids(rec.get("ucas"))]
    advs = {a.get("id"): a for a in analysis.get("adversary_assumptions") or []}
    loss_ids = _ids(scenario.get("loss_ids"))
    if not loss_ids:
        vulns = {v.get("id"): v for v in analysis.get("vulnerabilities") or []}
        loss_ids = list(
            dict.fromkeys(
                lid
                for v in _ids(rec.get("vulnerabilities"))
                for lid in _ids((vulns.get(v) or {}).get("losses"))
            )
        )
    return {
        "loss_scenario_id": ls,
        "losses": [
            {"id": lid, "statement": (losses.get(lid) or {}).get("statement")} for lid in loss_ids
        ],
        "requirements": [
            {k: r.get(k) for k in ("id", "statement", "evidence_kind", "observation_role")}
            for r in analysis.get("requirements") or []
            if ls and ls in _ids(r.get("loss_scenarios"))
        ],
        "controller_constraints": [
            {"uca": u.get("id"), "statement": u.get("controller_constraint")}
            for u in ucas
            if u.get("controller_constraint")
        ],
        "adversaries": [
            {
                k: advs[a].get(k)
                for k in ("id", "actor_role", "access_basis", "verbs", "locus_label")
            }
            for a in _ids(rec.get("adversaries"))
            if a in advs
        ],
    }
