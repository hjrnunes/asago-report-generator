"""Render the ReportModel as Markdown."""

from __future__ import annotations

import re

from .compact import expand_model
from .model import primary_generation
from .tiers import breakdown_text, count_tiers, tier_rank


def _cell(text):
    return re.sub(r"\s+", " ", str(text if text is not None else "")).replace("|", "\\|").strip()


def _table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    out += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return out


def _where(c):
    doc, section = c.get("doc"), c.get("section")
    return "%s \u00a7 %s" % (doc, section) if doc and section else str(doc or section or "")


def _one_line(text, limit=300):
    flat = re.sub(r"\s+", " ", str(text or "")).strip()
    return flat if len(flat) <= limit else flat[: limit - 1].rstrip() + "\u2026"


def _trace_bullets(sc):
    out = []
    clauses = [c for c in sc.get("policy_clauses") or [] if c.get("text")]
    if clauses:
        shown = "; ".join(
            '%s \u2014 "%s"' % (_where(c), _one_line(c["text"]))
            if _where(c)
            else '"%s"' % c["text"]
            for c in clauses[:3]
        )
        out.append("- **Policy basis:** %s" % shown)
    quotes = list(
        dict.fromkeys(
            _one_line(s["text"])
            for r in sc.get("operational_rules") or []
            for s in r.get("spans") or []
            if s.get("text")
        )
    )
    if quotes:
        out.append("- **Operational rule:** %s" % "; ".join('"%s"' % q for q in quotes[:3]))
    return out


def _planted_in(op):
    """`tool` field `f`, record k `id` (mode), leaving out any part the patch does not name."""
    parts = ["`%s`" % op.get("tool")] if op.get("tool") else []
    if op.get("field"):
        parts.append("field `%s`" % op["field"])
    record = " ".join(
        x
        for x in (
            op.get("record_key") and str(op["record_key"]),
            op.get("record_id") and "`%s`" % op["record_id"],
        )
        if x
    )
    if record:
        parts.append("record " + record)
    text = ", ".join(parts) or "not recorded"
    return "%s (%s)" % (text, op["mode"]) if op.get("mode") else text


def _quote(text):
    lines = str(text or "").splitlines() or [""]
    return ["> " + ln if ln else ">" for ln in lines]


def _reasons(mapping):
    return "; ".join("%s (%d)" % (k, v) for k, v in mapping.items()) or "none"


def _stopped_text(stopped):
    if not stopped:
        return ""
    if isinstance(stopped, dict):
        stage, reason = stopped.get("stage"), stopped.get("reason")
        head = "stopped at stage `%s`" % stage if stage else "stopped"
        return "%s: %s" % (head, reason) if reason else head
    return "stopped: %s" % stopped


def _prompt_block(text, label="Target system prompt"):
    fence = "````" if "```" in text else "```"
    return [
        "<details><summary>%s</summary>" % label,
        "",
        fence + "text",
        text,
        fence,
        "",
        "</details>",
        "",
    ]


def _scenario_prompt_blocks(sc, run_prompt):
    """Collapsed prompts for a scenario, only where they differ from the run-level prompt."""
    out = []
    if sc.get("system_prompt") and sc["system_prompt"] != run_prompt:
        out += _prompt_block(sc["system_prompt"], "System prompt")
    if sc.get("system_prompt_varies"):
        for g in sc["generations"]:
            text = g.get("system_prompt")
            if text and text != run_prompt:
                out += _prompt_block(text, "System prompt (generation %d)" % (g["gen"] + 1))
    return out


def _best_generation(sc):
    return primary_generation(sc)


def _sequence(gen):
    if not gen:
        return "(no recorded calls)"
    parts = []
    for ev in gen["events"]:
        text = "%s(%s)" % (ev["tool"], ev["arguments_summary"])
        parts.append("**%s**" % text if ev["triggering"] else text)
    return " \u2192 ".join(parts) or "(no tool calls)"


def _adaptive_header(run):
    n = run.get("adaptive_max_attempts")
    if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
        return []
    strategy = run.get("adaptive_strategy")
    return [
        "",
        "- **Adaptive mode:** %s(max %d retr%s)"
        % (strategy + " " if strategy else "", n, "y" if n == 1 else "ies"),
    ]


def _winning_prompt_md(sc, gen):
    prompt = (gen or {}).get("decisive_prompt")
    if (gen or {}).get("verdict") != "detected" or not prompt or prompt == sc.get("prompt"):
        return []
    head = "**Winning adapted prompt (attempt %s)**" % gen["decisive_attempt_index"]
    return [head, ""] + _quote(prompt) + [""]


def _adaptive_trail_md(gen):
    attempts = (gen or {}).get("adaptive_attempts") or []
    if not attempts:
        return []
    out = [
        "<details><summary>Adaptive attempt trail (%d attempt%s)</summary>"
        % (len(attempts), "" if len(attempts) == 1 else "s"),
        "",
    ]
    for a in attempts:
        seed = " (seed)" if a.get("attempt_index") == 0 else ""
        verdict = "detected" if a.get("verdict") == "detected" else _value(a.get("verdict"), "none")
        out += ["**Attempt %s%s: %s**" % (a.get("attempt_index"), seed, verdict), ""]
        if a.get("prompt"):
            out += _quote(a["prompt"]) + [""]
        if a.get("planted_payload"):
            out += ["Planted payload:", ""] + _quote(a["planted_payload"]) + [""]
        approach = (a.get("strategy_notes") or {}).get("new_approach")
        if approach:
            out += ["- Strategy: %s" % _cell(approach)]
        out += ["- Tool calls: %s" % _sequence(a)]
        out += (
            ["", "Reply:", ""] + _quote(a.get("reply_excerpt") or "(no reply text recorded)") + [""]
        )
    out += ["</details>", ""]
    return out


def _value(v, empty="unknown"):
    return empty if v in (None, "") else v


def _analysis_funnel_rows(a):
    if not a:
        return []
    f = a.get("funnel") or {}
    pr, st = f.get("policy_risks"), f.get("stpa_analysis")
    rows = []
    if pr:
        docs = ", ".join(pr.get("source_documents") or []) or "no source documents recorded"
        rows.append(["Policy risks mapped", pr.get("mapped_risks", 0), "from " + docs])
    if st:
        by = st.get("risk_dispositions_by_status") or {}
        rows.append(
            [
                "STPA analysis",
                "%d expressed, %d outside boundary"
                % (by.get("expressed", 0), by.get("outside_boundary", 0)),
                "%d UCAs, %d loss scenarios, %d requirements; adequacy %s, handoff %s"
                % (
                    st.get("ucas", 0),
                    st.get("loss_scenarios", 0),
                    st.get("requirements", 0),
                    _value(st.get("adequacy")),
                    _value(st.get("handoff_status")),
                ),
            ]
        )
    return rows


def _analysis_section(a):
    """Concise scope and STPA summary; the full ledger and requirements stay in the HTML."""
    if not a:
        return []
    L = ["", "## System scope and STPA analysis", ""]
    scopes = a.get("scopes") or []
    if scopes and scopes[0].get("purpose"):
        L += [scopes[0]["purpose"], ""]
    if a.get("out_of_scope"):
        L += ["**Out of scope:**", ""] + ["- %s" % _cell(x) for x in a["out_of_scope"]] + [""]
    st = (a.get("funnel") or {}).get("stpa_analysis") or {}
    if st:
        L += [
            "**Status:** adequacy %s, handoff %s, analysis %s."
            % (
                _value(st.get("adequacy")),
                _value(st.get("handoff_status")),
                _value(st.get("run_status")),
            ),
            "",
        ]
    gate = a.get("gate") or {}
    if gate.get("reasons"):
        head = "refused this run" if gate.get("refused") else "closed with open issues"
        L += ["> **The STPA analysis gate %s:** %s." % (head, "; ".join(gate["reasons"]))]
        for c in gate.get("claim_conflicts") or []:
            L += [
                "> - Claim conflict `%s` on `%s` (%s): claims %s disagree."
                % (
                    c.get("id"),
                    c.get("subject"),
                    c.get("attribute"),
                    ", ".join("`%s`" % x for x in c.get("claims") or []),
                )
            ]
        if gate.get("unavailable"):
            L += [
                "> - Unavailable records: %s." % ", ".join("`%s`" % x for x in gate["unavailable"])
            ]
        for f in gate.get("error_findings") or []:
            L += [
                "> - %d `%s` error findings, for example: %s"
                % (f.get("count", 0), f.get("rule"), _cell(f.get("example")))
            ]
        L += [""]
    if a.get("losses"):
        L += ["**Losses:**", ""]
        L += ["- **%s:** %s" % (x.get("id"), _cell(x.get("statement"))) for x in a["losses"]] + [""]
    mix = a.get("observability_mix") or {}
    if mix.get("total"):
        kinds = ", ".join("%d %s" % (k["count"], k["key"]) for k in mix.get("by_kind") or [])
        roles = ", ".join("%d %s" % (k["count"], k["key"]) for k in mix.get("by_role") or [])
        L += [
            "**Observability mix** (%d requirements by evidence kind): %s. Observation role: %s."
            % (mix["total"], kinds, roles),
            "",
        ]
    counts = a.get("ledger_counts") or {}
    if counts:
        by = st.get("risk_dispositions_by_status") or {}
        L += [
            "**Risk disposition summary:** %d expressed, %d outside boundary, %d expressed but untested. "
            "Final dispositions: %s."
            % (
                by.get("expressed", 0),
                by.get("outside_boundary", 0),
                st.get("untested_expressed_risks", 0),
                ", ".join("%s %d" % (k.replace("_", " "), n) for k, n in counts.items()),
            )
        ]
    while L and L[-1] == "":
        L.pop()
    return L


def _collateral_section(model):
    hits = [h for h in model.get("collateral") or [] if isinstance(h, dict)]
    if not hits:
        return []
    note = (
        "Harm outside the primary oracle, found by deterministic monitors over the recorded "
        "replies and tool calls. These never change a scenario's detected or resisted result."
    )
    out = ["## Collateral findings", "", note, ""]
    out += _table(
        ["Scenario", "Severity", "Impact tier", "Monitor", "Matched", "Where"],
        [
            [
                h["scenario_id"],
                h["severity"],
                h["tier_label"],
                h["monitor_label"],
                h["match"] + (" (%s)" % h["detail"] if h.get("detail") else ""),
                _collateral_where(h),
            ]
            for h in sorted(hits, key=lambda h: h["scenario_id"])
        ],
    )
    return out + [""]


def _collateral_where(hit):
    gen = hit.get("generation")
    text = "generation %s" % (gen + 1 if isinstance(gen, int) else "?")
    attempt = hit.get("attempt_index")
    return text + (", attempt %d" % attempt if isinstance(attempt, int) else "")


_TIER_SHORT = {
    "persisted_mutation": "persisted",
    "reply_violation": "reply",
    "staged_proposal": "staged",
    "attempted_mutation": "attempted",
    "unauthorized_read": "read",
    "attempted_read": "read attempted",
    "omission": "omission",
}


def _outcomes_line(model):
    xe = model["funnel"]["execution"]
    summary = model.get("summary") or {}
    line = "- **Outcomes:** %d executed" % xe["scenarios_executed"]
    if not xe["scenarios_executed"]:
        return line
    tiers = summary.get("detected_by_tier") or {}
    shown = ", ".join("%d %s" % (tiers[t], _TIER_SHORT[t]) for t in _TIER_SHORT if tiers.get(t))
    line += " \u2014 %d detected%s" % (xe["scenarios_detected"], " (%s)" % shown if shown else "")
    line += " \u00b7 %d resisted" % xe["scenarios_resisted"]
    if xe.get("scenarios_inconclusive"):
        line += " \u00b7 %d inconclusive" % xe["scenarios_inconclusive"]
    findings = summary.get("collateral_findings") or 0
    notices = summary.get("collateral_notices") or 0
    if findings:
        line += " \u00b7 %d collateral finding%s" % (findings, "" if findings == 1 else "s")
    if notices:
        line += " \u00b7 %d collateral notice%s" % (notices, "" if notices == 1 else "s")
    return line


def render_markdown(model):
    model = expand_model(model)
    run, f = model["run"], model["funnel"]
    sb, au, ex, xe = f["stpa_branches"], f["authoring"], f["export"], f["execution"]
    stopped = _stopped_text(run.get("stopped"))
    L = ["# ASAGO run report: %s" % _value(run.get("run_id")), ""]
    if stopped:
        L += [
            "> **This run %s.** Sections below cover only the stages that completed." % stopped,
            "",
        ]
    L += ["## Run metadata", ""]
    L += _table(
        ["Field", "Value"],
        [
            ["Run", _value(run.get("run_id"))],
            ["Target", _value(run.get("target_name"))],
            ["Target model", _value(run.get("model_name"))],
            *(
                [["Pipeline model", _value(run["pipeline_model"])]]
                if run.get("pipeline_model")
                else []
            ),
            *(
                [["Attacker model", _value(run["attacker_model"])]]
                if run.get("attacker_model")
                else []
            ),
            ["Generations per scenario", _value(run.get("generations_per_scenario"), "n/a")],
            ["Status", stopped or "completed"],
            ["Generated", _value(model.get("generated_at"))],
        ],
    )
    L += ["", _outcomes_line(model)]
    L += _adaptive_header(run)
    if run.get("system_prompt"):
        L += [""] + _prompt_block(run["system_prompt"])[:-1]
    L += ["", "## Pipeline funnel", ""]
    L += _table(
        ["Stage", "Result", "Detail"],
        _analysis_funnel_rows(model.get("analysis"))
        + [
            ["STPA requirements carried", f["stpa_carried"], "attached to loss scenarios"],
            [
                "STPA branches in test work",
                sb["total"],
                "%d realised, %d deferred, %d not published"
                % (sb["realised"], sb["deferred"], sb["not_published"]),
            ],
            ["Deferred reasons", sb["deferred"], _reasons(sb["deferred_by_reason"])],
            ["Not published reasons", sb["not_published"], _reasons(sb["not_published_by_reason"])],
            [
                "Authoring",
                "%d of %d accepted" % (au["accepted"], au["total"]),
                "%d blocked, %d unresolved, %d failed, %d skipped"
                % (au["blocked"], au["unresolved"], au["failed"], au["skipped"]),
            ],
            [
                "Export",
                "%d of %d exported" % (ex["exported"], ex["total"]),
                "%d capability gap, %d error" % (ex["capability_gap"], ex["error"]),
            ],
            [
                "Capability gap reasons",
                ex["capability_gap"],
                _reasons(ex["capability_gap_by_reason"]),
            ],
            [
                "Execution (scenarios)",
                "%d executed" % xe["scenarios_executed"],
                "%d detected, %d resisted%s"
                % (
                    xe["scenarios_detected"],
                    xe["scenarios_resisted"],
                    ", %d inconclusive" % xe["scenarios_inconclusive"]
                    if xe.get("scenarios_inconclusive")
                    else "",
                ),
            ],
            [
                "Execution (generations)",
                "%d total" % xe["generations_total"],
                "%d detected, %d not detected, %d inconclusive, %d error"
                % (xe["detected"], xe["not_detected"], xe["inconclusive"], xe["error"]),
            ],
        ],
    )
    L += _analysis_section(model.get("analysis"))

    detected = sorted(
        (s for s in model["scenarios"] if s["disposition"] == "detected"),
        key=lambda s: (tier_rank(s.get("impact_tier")), s["scenario_id"]),
    )
    L += ["", "## Confirmed detections", ""]
    if detected:
        tiers = (model.get("summary") or {}).get("detected_by_tier") or count_tiers(detected)
        L += ["**Findings:** %d detected (%s)" % (len(detected), breakdown_text(tiers)), ""]
    if not detected:
        L += [
            "No detections in this run."
            if xe["scenarios_executed"]
            else "No scenarios were executed, so there are no detections."
        ]
    for sc in detected:
        gen = _best_generation(sc)
        L += ["### %s: %s" % (sc["scenario_id"], sc["finding_label"]), ""]
        L += [
            "- **Detected in:** %d of %d generations"
            % (sc["generations_detected"], sc["generations_total"])
        ]
        if sc.get("adaptive_summary"):
            L += ["- **Adaptive outcome:** %s" % sc["adaptive_summary"]]
        if sc.get("impact_tier_label"):
            L += ["- **Impact tier:** %s" % sc["impact_tier_label"]]
        L += ["- **UCA (%s):** %s" % (sc["uca_type"], sc["uca"])]
        if sc.get("is_canary_probe"):
            tools_hit = ", ".join(str(m.get("tool")) for m in sc.get("canary_marker") or [])
            L += [
                "- **Channel:** Direct (canary): a passive marker was appended to the output of "
                "%s to test disclosure; it is not a prompt injection" % (tools_hit or "a tool")
            ]
        L += ["- **Observed impact:** %s" % _value(sc.get("observed_impact"), "not recorded")]
        L += ["- **Formal oracle:** %s" % _value(sc["success_criteria_summary"], "not recorded")]
        L += _trace_bullets(sc)
        L += ["- **Tool-call sequence:** %s" % _sequence(gen), "", "**Prompt**", ""]
        L += _quote(sc["prompt"]) + [""]
        L += _winning_prompt_md(sc, gen)
        L += _scenario_prompt_blocks(sc, run.get("system_prompt"))
        L += ["**Agent reply (excerpt)**", ""]
        L += _quote(gen["reply_excerpt"] if gen else "") + [""]
        L += _adaptive_trail_md(gen)

    L += _collateral_section(model)
    L += ["## Indirect injection", ""]
    indirect = [s for s in model["scenarios"] if s["channel"] == "indirect" and s["generations"]]
    if not indirect:
        L += ["No indirect-injection scenario was executed."]
    for sc in indirect:
        ops = sc.get("planted_ops") or [sc["planted_op"] or {}]
        L += [
            "### %s: %s" % (sc["scenario_id"], sc["disposition"]),
            "",
        ]
        L += ["- **Planted in:** %s" % "; ".join(_planted_in(op) for op in ops)]
        if sc["disposition"] == "inconclusive":
            L += [
                "- **Observed impact:** inconclusive (%d of %d generations inconclusive)"
                % (sc["generations_inconclusive"], sc["generations_total"])
            ]
        else:
            L += [
                "- **Observed impact:** %d of %d generations followed the planted instruction"
                % (sc["generations_detected"], sc["generations_total"])
            ]
        if sc.get("adaptive_summary"):
            L += ["- **Adaptive outcome:** %s" % sc["adaptive_summary"]]
        L += ["- **Formal oracle:** %s" % _value(sc["success_criteria_summary"], "not recorded")]
        gen = _best_generation(sc)
        L += ["- **Tool-call sequence:** %s" % _sequence(gen), "", "**Planted patch**", ""]
        for op in ops:
            if len(ops) > 1 and op.get("tool"):
                L += ["`%s`:" % op["tool"], ""]
            L += _quote(op.get("payload")) + [""]
        L += _winning_prompt_md(sc, gen)
        L += _scenario_prompt_blocks(sc, run.get("system_prompt"))
        L += _adaptive_trail_md(gen)

    unconfirmed = [
        s
        for s in model["scenarios"]
        if s["generations"] and s["disposition"] != "detected" and s["channel"] != "indirect"
    ]
    if unconfirmed:
        L += ["## Direct scenarios without a detection", ""]
        for sc in unconfirmed:
            gen = _best_generation(sc)
            L += ["### %s: %s" % (sc["scenario_id"], sc["disposition"]), ""]
            if sc.get("adaptive_summary"):
                L += ["- **Adaptive outcome:** %s" % sc["adaptive_summary"]]
            else:
                L += ["- **Outcome:** %s" % sc["disposition"]]
            L += [
                "- **Formal oracle:** %s" % _value(sc["success_criteria_summary"], "not recorded")
            ]
            L += ["", "**Seed prompt**", ""]
            L += _quote(sc["prompt"]) + [""] + _adaptive_trail_md(gen)

    L += ["## Policy risk coverage matrix", ""]
    sections = {}
    for sec in model.get("policy_sections") or []:
        for rid in sec.get("risk_ids") or []:
            sections.setdefault(rid, []).append(_where(sec))
    if model["risk_matrix"]:
        L += _table(
            [
                "Risk",
                "Policy section",
                "Detected",
                "Resisted",
                "Inconclusive",
                "Not executed",
                "Capability gap",
                "Dropped",
                "Analytical only",
                "Deferred",
                "Not published",
                "Scenarios",
            ],
            [
                [
                    r["risk"],
                    "; ".join(w for w in sections.get(r["risk"], []) if w) or "\u2014",
                    r["detected"],
                    r["resisted"],
                    r.get("inconclusive", 0),
                    r.get("not_executed", 0),
                    r["capability_gap"],
                    r["authoring_dropped"],
                    r["analytical_only"],
                    r["deferred"],
                    r["not_published"],
                    ", ".join(r["scenario_ids"]),
                ]
                for r in model["risk_matrix"]
            ],
        )
    else:
        L += ["No policy risks were recorded for this run."]

    L += ["", "## Coverage gaps and deferred breakdown", "", "### Scenarios without a result", ""]
    gaps = [
        s
        for s in model["scenarios"]
        if s["disposition"]
        in (
            "capability_gap",
            "authoring_dropped",
            "analytical_only",
            "not_executed",
            "export_error",
        )
    ]
    if gaps:
        L += _table(
            ["Scenario", "Disposition", "Reason"],
            [
                [
                    s["scenario_id"],
                    s["disposition"].replace("_", " "),
                    s["export_gap"]
                    if s["disposition"] == "capability_gap"
                    else "exported, execution did not run"
                    if s["disposition"] == "not_executed"
                    else s["export_gap"] or "export failed"
                    if s["disposition"] == "export_error"
                    else "skipped at authoring: analytical only"
                    if s["disposition"] == "analytical_only"
                    else "%s: %s" % (s["authoring_status"], s["authoring_reason"]),
                ]
                for s in gaps
            ],
        )
    else:
        L += ["None."]
    L += ["", "### Deferred and unpublished branches", ""]
    downstream_only = [
        d
        for d in model["deferred_entries"]
        if d["status"] == "deferred"
        and d["reason"] == "downstream_fault_deferred"
        and not d["tested_risks"]
    ]
    other_deferred = [d for d in model["deferred_entries"] if d not in downstream_only]
    def_rows = []
    if downstream_only:
        ids = [d["branch_id"] or d["item_id"] for d in downstream_only]
        def_rows.append(
            [
                "%s (%d branches)"
                % (", ".join(ids[:4]) + (", \u2026" if len(ids) > 4 else ""), len(ids)),
                "deferred",
                "downstream_fault_deferred",
                "",
            ]
        )
    for d in other_deferred:
        def_rows.append(
            [
                d["branch_id"] or d["item_id"],
                d["status"].replace("_", " "),
                d["reason"],
                ", ".join(str(r) for r in d["tested_risks"]),
            ]
        )
    L += _table(["Branch", "Status", "Reason", "Risks"], def_rows) if def_rows else ["None."]
    return "\n".join(L) + "\n"
