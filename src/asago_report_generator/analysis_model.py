"""Interpret the policy-mapping and STPA-analysis envelopes into ``model["analysis"]``.

Pure functions over plain data: the slim envelopes the loader projected from
``01-risks`` and ``02-analysis``, joined with the downstream risk matrix and
scenarios. A bundle without either envelope interprets to ``None``.
"""

from __future__ import annotations

import re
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


_SECTION_COUNTS = ("detected", "resisted", "inconclusive", "not_executed", "capability_gap")


def _natkey(value):
    return [
        (0, int(t), "") if t.isdigit() else (1, 0, t)
        for t in re.split(r"(\d+)", str(value or ""))
        if t
    ]


def _dedup_clauses(items):
    """Unique ``{doc, section, text}`` clauses in first-seen order.

    Expanded taxonomy risks cite the same policy sentence, so a loss or scenario would
    otherwise repeat it once per risk.
    """
    seen, out = set(), []
    for c in items:
        if not isinstance(c, dict):
            continue
        key = (str(c.get("doc") or ""), str(c.get("section") or ""), str(c.get("text") or ""))
        if key in seen or not (key[1] or key[2]):
            continue
        seen.add(key)
        out.append({"doc": key[0], "section": key[1], "text": key[2]})
    return out


def _risk_info(policy):
    return {
        r.get("risk_id"): {
            "grounding_confidence": r.get("grounding_confidence"),
            "accepted_by": r.get("accepted_by"),
            "evidence": [e for e in _recs(r, "evidence")],
        }
        for r in _recs(policy or {}, "risks")
        if r.get("risk_id")
    }


def _policy_sections(ledger):
    """Policy sections with the risks they ground and how those risks fared in testing."""
    groups = {}
    for row in ledger:
        for e in row.get("evidence") or []:
            key = (str(e.get("doc") or ""), str(e.get("section") or ""))
            g = groups.setdefault(key, {"risks": {}, "clauses": []})
            g["risks"][row["risk"]] = row["disposition"]
            g["clauses"].append(e)
    out = []
    for (doc, section), g in sorted(
        groups.items(), key=lambda kv: (_natkey(kv[0][0]), _natkey(kv[0][1]))
    ):
        disps = Counter(g["risks"].values())
        out.append(
            {
                "doc": doc,
                "section": section,
                "risk_ids": sorted(g["risks"]),
                "clauses": _dedup_clauses(g["clauses"]),
                "counts": {k: disps[k] for k in _SECTION_COUNTS},
            }
        )
    return out


def _operational_rules(stpa, records, scenarios):
    """Each responsibility constraint with the UCAs, requirements and scenarios it governs.

    A constraint belongs to a responsibility; control actions name the responsibilities that
    issue them, UCAs are about control actions, and requirements derive from UCAs. A
    responsibility that traces to system constraints only governs the UCAs whose hazards those
    constraints address; one that traces to none governs every UCA it issues.
    """
    sc_by_vuln = {}
    for sc in _recs(stpa, "system_constraints"):
        for v in _ids(sc.get("vulnerabilities")):
            sc_by_vuln.setdefault(v, set()).add(sc.get("id"))
    disp = {s.get("scenario_id"): s.get("disposition") for s in scenarios}
    issued = {}
    for ca in _recs(stpa, "control_actions"):
        for r in _ids(ca.get("issuers")):
            issued.setdefault(r, set()).add(ca.get("id"))
    out = []
    for rc in sorted(_recs(stpa, "responsibility_constraints"), key=lambda r: _natkey(r.get("id"))):
        cas = issued.get(rc.get("responsibility"), set())
        traces = set(_ids(rc.get("traces_to")))
        ucas = [
            u
            for u in records["ucas"]
            if u.get("action") in cas
            and (
                not traces
                or traces
                & {c for v in _ids(u.get("vulnerabilities")) for c in sc_by_vuln.get(v, ())}
            )
        ]
        uca_ids = [u["id"] for u in ucas]
        reqs = [
            r
            for r in records["requirements"]
            if set(_ids(r.get("derived_from_ucas"))) & set(uca_ids)
        ]
        sids = sorted({s for u in ucas for s in _ids(u.get("scenario_ids"))}, key=_natkey)
        out.append(
            {
                "id": rc.get("id"),
                "responsibility": rc.get("responsibility"),
                "statement": rc.get("statement"),
                "basis": rc.get("basis"),
                "spans": [s for s in rc.get("spans") or [] if isinstance(s, dict)],
                "uca_ids": uca_ids,
                "requirement_ids": [r["id"] for r in reqs],
                "scenario_ids": sids,
                "scenarios": [{"id": s, "disposition": disp.get(s)} for s in sids],
            }
        )
    return out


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


def _loss_clauses(losses, info):
    out = []
    for loss in losses:
        evidence = [
            e for r in _ids(loss.get("from_risks")) for e in (info.get(r) or {}).get("evidence", [])
        ]
        out.append(
            {
                **loss,
                "policy_clauses": _dedup_clauses(evidence),
                "policy_clauses_raw": len(evidence),
            }
        )
    return out


def _stpa_records(stpa, scenarios, info=None):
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
        "losses": _loss_clauses(_recs(stpa, "losses"), info or {}),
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
    info = _risk_info(policy)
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
                "grounding_confidence": (info.get(rid) or {}).get("grounding_confidence"),
                "accepted_by": (info.get(rid) or {}).get("accepted_by"),
                "evidence": (info.get(rid) or {}).get("evidence") or [],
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
    records = _stpa_records(stpa or {}, scenarios, _risk_info(policy))
    ledger = _risk_ledger(policy, stpa, risk_matrix)
    return {
        "policy_sections": _policy_sections(ledger),
        "operational_rules": _operational_rules(stpa or {}, records, scenarios),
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


def _tested_risk_ids(scenario):
    return list(
        dict.fromkeys(
            str(r.get("id") or r.get("risk") or r.get("name")) if isinstance(r, dict) else str(r)
            for r in scenario.get("tested_risks") or []
        )
    )


def risk_evidence_by_id(scenarios, analysis):
    """How the mapper grounded each tested risk, once per risk id.

    Scenarios that test the same risk share one entry, so the model and the page do not repeat
    the cited clauses for every scenario. Risks with no recorded evidence are left out.
    """
    ledger = {r["risk"]: r for r in analysis.get("risk_ledger") or []}
    out = {}
    for s in scenarios:
        for risk in _tested_risk_ids(s):
            row = ledger.get(risk) or {}
            if risk not in out and row.get("evidence"):
                out[risk] = {
                    "grounding_confidence": row.get("grounding_confidence"),
                    "accepted_by": row.get("accepted_by"),
                    "evidence": row["evidence"],
                }
    return out


def scenario_policy_trace(scenario, evidence_by_id, analysis, operational_rules):
    """Policy clauses and operational rules behind one published scenario.

    Policy clauses come from the evidence of the risks the scenario tests (looked up in
    `evidence_by_id`). Operational rules are the safety requirements of its loss scenario and
    the responsibility constraints that govern its unsafe control action, each with the
    use-case sentences they cite.
    """
    evidence = {
        risk: evidence_by_id[risk] for risk in _tested_risk_ids(scenario) if risk in evidence_by_id
    }
    ls = _ls_id(scenario)
    rules = [
        {"id": r.get("id"), "statement": r.get("statement"), "spans": r.get("spans") or []}
        for r in analysis.get("requirements") or []
        if ls and ls in _ids(r.get("loss_scenarios"))
    ]
    sid = scenario.get("scenario_id")
    rules += [
        {"id": r["id"], "statement": r.get("statement"), "spans": r.get("spans") or []}
        for r in operational_rules
        if sid in _ids(r.get("scenario_ids"))
    ]
    seen = set()
    rules = [r for r in rules if not (r["id"] in seen or seen.add(r["id"]))]
    return {
        "policy_clauses": _dedup_clauses(e for v in evidence.values() for e in v["evidence"]),
        "operational_rules": [r for r in rules if r["statement"] or r["spans"]],
    }
