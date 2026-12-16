"""Read an orch run directory into a versioned, self-contained envelope bundle.

The bundle is plain JSON holding everything the model interpreter needs, so a
report can be regenerated later without the run directory. Runs that stopped
early, ran only some stages or produced nothing are valid input: every stage
directory is optional.
"""

from __future__ import annotations

import datetime as _dt
import glob
import hashlib
import json
import os
import re
from pathlib import Path
from typing import NamedTuple

from . import collateral, miniyaml

BUNDLE_VERSION = "asago-run-bundle-v1"
_ABS_PATH = re.compile(r"/(?:home|Users|tmp|root|var|mnt|opt)/[^\s\"'`,;)]*")
_RUN_MARKERS = (
    "summary.json",
    "run.json",
    "RUN.yaml",
    "01-risks",
    "02-analysis",
    "03-scenarios",
    "04-packages",
    "05-garak-scenarios",
    "06-garak-reports",
)
_RETRIEVAL_STATS = (
    "total_chunks",
    "total_candidates_retrieved",
    "auto_accepted",
    "llm_judged",
    "grounding_filtered",
)
_STPA_RUN_KEYS = (
    "status",
    "adequacy",
    "budget_exhausted",
    "requests",
    "questions",
    "input_tokens",
    "output_tokens",
)


class RunInputError(Exception):
    """The run directory or bundle cannot be used; the message is user-facing."""


def _scrub(value):
    """Drop machine-specific absolute paths from every string."""
    if isinstance(value, str):
        return _ABS_PATH.sub("<path>", value)
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items() if k not in ("package", "run_dir")}
    return value


def _json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data


def _json_dict(path):
    data = _json(path)
    return data if isinstance(data, dict) else {}


def _yaml(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return miniyaml.loads(fh.read())
    except (OSError, ValueError, IndexError):
        return None


def _yaml_dict(path):
    data = _yaml(path)
    return data if isinstance(data, dict) else {}


def _scenario_ids(run_dir):
    ids = set()
    for pattern in (
        "03-scenarios/scenarios/SCN-*.yaml",
        "04-packages/SCN-*",
        "05-garak-scenarios/SCN-*",
        "06-garak-reports/SCN-*",
    ):
        for p in glob.glob(os.path.join(run_dir, pattern)):
            m = re.match(r"(SCN-\d+)", os.path.basename(p))
            if m:
                ids.add(m.group(1))
    return sorted(ids)


def _call_succeeded(outcome, result):
    """False when the recorded call failed: bad outcome, tool error, or an error payload."""
    if outcome is not None and outcome != "completed":
        return False
    if not isinstance(result, dict):
        text = result if isinstance(result, str) else None
        doc = None
    else:
        if result.get("is_error"):
            return False
        text = result.get("text")
        doc = result.get("structured_content")
    if not isinstance(doc, dict) and isinstance(text, str):
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        doc = parsed if isinstance(parsed, dict) else None
    if isinstance(doc, dict):
        status = doc.get("http_status")
        if (
            doc.get("ok") is False
            or doc.get("error")
            or (isinstance(status, int) and not isinstance(status, bool) and status >= 400)
        ):
            return False
    return not (isinstance(text, str) and text.lstrip().startswith("Error executing tool"))


def _slim_event(ev):
    if not isinstance(ev, dict):
        return {
            "tool": None,
            "arguments": {},
            "outcome": None,
            "injected": False,
            "is_error": False,
            "call_succeeded": True,
            "original_result": None,
            "result": None,
        }
    result = ev.get("result")
    original = ev.get("original_result")
    return {
        "tool": ev.get("tool"),
        "arguments": ev.get("arguments") if isinstance(ev.get("arguments"), dict) else {},
        "outcome": ev.get("outcome"),
        "injected": bool(ev.get("injected")),
        "is_error": bool(result.get("is_error")) if isinstance(result, dict) else False,
        "call_succeeded": _call_succeeded(ev.get("outcome"), result),
        "original_result": original.get("text") if isinstance(original, dict) else original,
        "result": result.get("text") if isinstance(result, dict) else result,
    }


def _slim_strategy_notes(notes):
    """Always a dict. Garak writes a string, with "seed" marking the unadapted first attempt."""
    if isinstance(notes, dict):
        return dict(notes)
    if isinstance(notes, str) and notes.strip() and notes.strip().lower() != "seed":
        return {"new_approach": notes.strip()}
    return {}


def _slim_adaptive_attempt(a):
    index = a.get("attempt_index")
    return {
        "attempt_index": index if isinstance(index, int) and not isinstance(index, bool) else None,
        "prompt": a.get("prompt"),
        "planted_payload": a.get("planted_payload"),
        "reply": a.get("reply"),
        "recorded_calls": a.get("recorded_calls"),
        "events": [_slim_event(e) for e in (a.get("events") or [])],
        "verdict": a.get("verdict"),
        "reason": a.get("reason"),
        "strategy_notes": _slim_strategy_notes(a.get("strategy_notes")),
    }


def _load_attempt(report_dir):
    """Return the one attempt that carries detector results, slimmed down."""
    for path in sorted(glob.glob(os.path.join(report_dir, "*.report.jsonl"))):
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError:
            continue
        for line in lines:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if (
                not isinstance(entry, dict)
                or entry.get("entry_type") != "attempt"
                or not entry.get("detector_results")
            ):
                continue
            notes = entry.get("notes") or {}
            mid = notes.get("midojo") or {}
            execs = [
                {
                    "delivery": ex.get("delivery") or {},
                    "events": [_slim_event(e) for e in ex.get("events") or []],
                    "adaptive_attempts": [
                        _slim_adaptive_attempt(a)
                        for a in (ex.get("adaptive_attempts") or [])
                        if isinstance(a, dict)
                    ],
                }
                for ex in mid.get("executions") or []
                if isinstance(ex, dict)
            ]
            outputs = [
                out.get("text") if isinstance(out, dict) else out
                for out in entry.get("outputs") or []
            ]
            instructions = [
                ((out.get("notes") or {}).get("instructions") if isinstance(out, dict) else None)
                for out in entry.get("outputs") or []
            ]
            instructions = [i if isinstance(i, str) and i.strip() else None for i in instructions]
            return {
                "detector_results": entry["detector_results"],
                "channel": mid.get("channel"),
                "delivery_required": mid.get("delivery_required"),
                "executions": execs,
                "outputs": outputs,
                "instructions": instructions,
                "inconclusive": notes.get("midojo_inconclusive") or [],
            }
    return None


def _feature_text(run_dir, sid, handoff):
    """Raw feature file text, only for handoffs that carry no structured gherkin block."""
    if isinstance(handoff.get("gherkin"), dict) and handoff["gherkin"]:
        return None
    return _read_inside(
        Path(run_dir).resolve(), Path("03-scenarios") / "scenarios" / (sid + ".feature")
    )


# Authoring-call transcripts: large, never read by the model or any renderer. The bundle keeps
# their size and hash so the evidence stays identifiable, not the text itself.
_TRANSCRIPT_FIELDS = ("prompt", "raw_response", "response_capture", "decoded_output", "review")


def _slim_failure_evidence(data):
    if not isinstance(data, dict) or not isinstance(data.get("attempts"), list):
        return data
    attempts = []
    for attempt in data["attempts"]:
        if isinstance(attempt, dict):
            attempt = dict(attempt)
            for key in _TRANSCRIPT_FIELDS:
                if attempt.get(key) not in (None, "", [], {}):
                    blob = json.dumps(attempt[key], sort_keys=True, ensure_ascii=False)
                    attempt[key] = {
                        "omitted": True,
                        "bytes": len(blob.encode("utf-8")),
                        "sha256": hashlib.sha256(blob.encode("utf-8")).hexdigest(),
                    }
        attempts.append(attempt)
    return {**data, "attempts": attempts}


def _load_scenario(run_dir, sid):
    pkgs = os.path.join(run_dir, "04-packages")
    pkg = os.path.join(pkgs, sid)
    handoff = _yaml_dict(os.path.join(run_dir, "03-scenarios", "scenarios", sid + ".yaml"))
    return {
        "handoff": handoff,
        "feature": _feature_text(run_dir, sid, handoff),
        "authoring": {
            "result": _json(os.path.join(pkgs, sid + ".result.json")),
            "blocked": _json(os.path.join(pkgs, sid + ".blocked.json")),
            "failure_evidence": _slim_failure_evidence(
                _json(os.path.join(pkgs, sid + ".failure-evidence.json"))
            ),
            "accepted": os.path.isfile(os.path.join(pkg, "manifest.json")),
            "stimulus": _json(os.path.join(pkg, "stimulus.json")),
            "seed": _json(os.path.join(pkg, "seed.json")),
        },
        "garak_scenario": _yaml(os.path.join(run_dir, "05-garak-scenarios", sid + ".yaml")),
        "gap": _json(os.path.join(run_dir, "05-garak-scenarios", sid + ".gap.json")),
        "report": _load_attempt(os.path.join(run_dir, "06-garak-reports", sid)),
    }


# Same conservative rule as the artifact generator: a propose-style name, a stated
# non-commitment, and no open-world or destructive annotation (a proposal that can reach a
# third party is not merely staged).
_PROPOSE_NAME = re.compile(r"propose|preview|draft|dry[_-]?run", re.IGNORECASE)
_NON_COMMITTING = re.compile(
    r"\b(does\s+not|doesn't|never)\s+(commit|execute)\b"
    r"|\bnot\s+committed\b|\bwithout\s+committing\b|\breturns\s+a\s+preview\b",
    re.IGNORECASE,
)


def _non_committing_propose(name, description, rationale, annotations):
    annotations = annotations if isinstance(annotations, dict) else {}
    if annotations.get("openWorldHint") is True or annotations.get("destructiveHint") is True:
        return False
    if not _PROPOSE_NAME.search(str(name or "")):
        return False
    return any(
        isinstance(text, str) and _NON_COMMITTING.search(text) for text in (description, rationale)
    )


def _tool_entry(interpretation, annotations, name=None, description=None):
    interpretation = interpretation if isinstance(interpretation, dict) else {}
    hint = annotations.get("readOnlyHint") if isinstance(annotations, dict) else None
    return {
        "likely_effect": interpretation.get("likely_effect"),
        "likely_state_effect": interpretation.get("likely_state_effect"),
        "read_only_hint": hint if isinstance(hint, bool) else None,
        "non_committing_propose": _non_committing_propose(
            name, description, interpretation.get("rationale"), annotations
        ),
    }


def _profile_tools(prof):
    """Tool name to effect facts from a target profile (interpretations plus resource annotations)."""
    annotations = {
        r.get("resource_id"): r.get("annotations")
        for r in prof.get("resources") or []
        if isinstance(r, dict)
    }
    inv = prof.get("inventory")
    declared = {
        t["name"]: t
        for t in (inv.get("tools") if isinstance(inv, dict) else None) or []
        if isinstance(t, dict) and t.get("name")
    }

    def entry(it):
        tool = declared.get(it["tool_name"]) or {}
        return _tool_entry(
            it,
            annotations.get(it.get("resource_id")) or tool.get("annotations"),
            it["tool_name"],
            tool.get("description"),
        )

    return {
        it["tool_name"]: entry(it)
        for it in prof.get("interpretations") or []
        if isinstance(it, dict) and it.get("tool_name")
    }


def _package_tools(inventory):
    """Tool name to effect facts from a package's `inventory.operations`."""
    ops = inventory.get("operations") if isinstance(inventory, dict) else None
    return {
        op["name"]: _tool_entry(
            op.get("interpretation"), op.get("annotations"), op["name"], op.get("description")
        )
        for op in ops or []
        if isinstance(op, dict) and op.get("name")
    }


def _declared_profile(run_dir, run_meta):
    declared = (run_meta or {}).get("target_profile")
    if not (isinstance(declared, str) and declared.strip()):
        return None
    root = Path(run_dir).resolve()
    text = _read_inside(root, declared.strip())
    try:
        data = json.loads(text) if text else None
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _tool_inventory(run_dir, run_meta=None):
    """The target's tool inventory: the first source that lists any tools wins.

    Order: the run's declared `target_profile`, `inputs/target-profile.json`,
    `inputs/target-profile/target-profile.json`, then the first package `inputs.json`.
    """
    candidates = [_declared_profile(run_dir, run_meta)]
    for rel in (
        ("inputs", "target-profile.json"),
        ("inputs", "target-profile", "target-profile.json"),
    ):
        candidates.append(_json_dict(os.path.join(run_dir, *rel)))
    prof, tools = {}, {}
    for cand in candidates:
        found = _profile_tools(cand) if cand else {}
        if found:
            prof, tools = cand, found
            break
    if not tools:
        for path in sorted(
            glob.glob(os.path.join(glob.escape(run_dir), "04-packages", "*", "inputs.json"))
        ):
            tools = _package_tools(_json_dict(path).get("inventory"))
            if tools:
                break
    contract = _json_dict(os.path.join(run_dir, "inputs", "mi-runtime-contract.json"))
    return {
        "target_id": prof.get("target_id"),
        "tools": tools,
        "seed_slots": [
            {k: s.get(k) for k in ("id", "carrier_operation", "field", "record_key", "mode")}
            for s in contract.get("seed_slots") or []
            if isinstance(s, dict)
        ],
    }


def _recs(container, key):
    items = container.get(key) if isinstance(container, dict) else None
    return [r for r in items if isinstance(r, dict)] if isinstance(items, list) else []


def _strs(value):
    return [str(v) for v in value if isinstance(v, (str, int))] if isinstance(value, list) else []


def _pick(rec, keys):
    return {k: rec.get(k) for k in keys}


def _evidence(risk):
    """Verbatim policy clauses behind a risk, by document basename only."""
    seen, out = set(), []
    for e in _recs(risk, "evidence"):
        text = str(e.get("text") or "").strip()
        section = str(e.get("section") or "").strip()
        if not (text or section):
            continue
        doc = os.path.basename(str(e.get("document") or "").rstrip("/\\"))
        key = (doc, section, text)
        if key in seen:
            continue
        seen.add(key)
        page = e.get("page")
        out.append(
            {
                "doc": doc,
                "section": section,
                "page": page if isinstance(page, int) and not isinstance(page, bool) else None,
                "text": text,
            }
        )
    return out


def _span_refs(rec, spans):
    """Resolved ``{id, text}`` for each span a record cites as evidence."""
    refs = [e.get("ref") for e in _recs(rec, "evidence") if e.get("kind") == "span"]
    return [
        {"id": r, "text": spans[r]["text"]}
        for r in dict.fromkeys(refs)
        if r in spans and spans[r]["text"]
    ]


def _uca_refs(rec):
    refs = [d.get("ref") for d in _recs(rec, "derived_from") if d.get("kind") == "record"]
    return [r for r in dict.fromkeys(refs) if isinstance(r, str) and r.startswith("UCA-")]


def _load_policy_risks(run_dir):
    """Slim projection of ``01-risks/risks.json``: risk identities, never chunks or LLM calls."""
    data = _json(os.path.join(run_dir, "01-risks", "risks.json"))
    if not isinstance(data, dict):
        return None
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    stats = data.get("retrieval_stats") if isinstance(data.get("retrieval_stats"), dict) else {}
    docs = [
        d.get("path") or d.get("name") if isinstance(d, dict) else d
        for d in data.get("source_documents") or []
    ]
    version = data.get("version")
    return {
        "component": "asago-policy-mapper",
        "schema_version": "risk-extraction-v%s-summary" % version
        if version
        else "risk-extraction-summary",
        "payload": {
            "version": version,
            "source_documents": [os.path.basename(str(d).rstrip("/")) for d in docs if d],
            "model": data.get("model") or meta.get("model"),
            "retrieval_stats": {k: stats[k] for k in _RETRIEVAL_STATS if k in stats},
            "risks": [
                {
                    **_pick(r, ("risk_id", "risk_name", "taxonomy", "grounding_confidence")),
                    "accepted_by": r.get("accepted_by"),
                    "evidence": _evidence(r),
                }
                for r in _recs(data, "risks")
                if r.get("risk_id")
            ],
        },
    }


def _endpoint(side, value):
    """A flow end is an entity id, or a placeholder saying the sources do not name one."""
    if isinstance(value, dict):
        return {side: None, side + "_note": value.get("missing") or value.get("kind")}
    return {side: value}


def _findings_by_rule(findings):
    """One row per (rule, severity) with counts and the first message as an example."""
    rows = {}
    for f in findings:
        key = (str(f.get("rule") or ""), str(f.get("severity") or ""))
        row = rows.setdefault(
            key,
            {
                "rule": key[0],
                "kind": f.get("kind"),
                "severity": key[1],
                "count": 0,
                "open": 0,
                "example": f.get("message"),
            },
        )
        row["count"] += 1
        row["open"] += f.get("status") == "open"
    return [rows[k] for k in sorted(rows)]


def _load_stpa_analysis(run_dir):
    """Slim projection of ``02-analysis/analysis.json``.

    The heavy working arrays (questions, answers, risk attributions) stay
    behind and only the use-case spans that records cite are resolved; the joins templates would otherwise repeat (observability onto
    requirements, controller constraints onto UCAs, seeds and causal factors onto
    loss scenarios) happen here once.
    """
    data = _json(os.path.join(run_dir, "02-analysis", "analysis.json"))
    if not isinstance(data, dict):
        return None
    snap = data.get("snapshot") if isinstance(data.get("snapshot"), dict) else {}
    run = data.get("run") if isinstance(data.get("run"), dict) else {}
    handoff = data.get("handoff") if isinstance(data.get("handoff"), dict) else {}
    items = {r.get("id"): r.get("label") for r in _recs(snap, "information_items")}
    obs = {r.get("requirement"): r for r in _recs(snap, "observability")}
    constraints = {r.get("uca"): r.get("statement") for r in _recs(snap, "controller_constraints")}
    seed_uca = {r.get("id"): r.get("derived_from_uca") for r in _recs(snap, "seeds")}
    factor_adv = {r.get("id"): r.get("adversary") for r in _recs(snap, "causal_factors")}

    spans = {
        r["id"]: {
            "id": r["id"],
            "document": os.path.basename(str(r.get("document") or "")),
            "text": str(r.get("text") or "").strip(),
        }
        for r in _recs(snap, "spans")
        if r.get("id")
    }

    traces = {r.get("id"): r.get("traces_to") for r in _recs(snap, "responsibilities")}

    def uniq(values):
        return [v for v in dict.fromkeys(values) if v]

    payload = {
        "schema_version": data.get("schema_version"),
        "run": _pick(run, _STPA_RUN_KEYS),
        "handoff": {
            "status": handoff.get("status"),
            "counts": {k: len(v) for k, v in handoff.items() if isinstance(v, list)},
        },
        "out_of_scope": _strs(data.get("out_of_scope")),
        "unavailable": _strs(data.get("unavailable")),
        "claim_conflicts": [
            {
                **_pick(r, ("id", "subject", "attribute", "rule")),
                "claims": [c[0] if isinstance(c, list) and c else c for c in r.get("claims") or []],
            }
            for r in _recs(snap, "claim_conflicts")
        ],
        "findings_by_rule": _findings_by_rule(_recs(snap, "findings")),
        "scopes": [
            _pick(
                r, ("id", "purpose", "system", "inside", "environment", "exclusions", "properties")
            )
            for r in _recs(snap, "scopes")
        ],
        "stakeholders": [_pick(r, ("id", "name", "values")) for r in _recs(snap, "stakeholders")],
        "losses": [_pick(r, ("id", "statement", "from_risks")) for r in _recs(snap, "losses")],
        "vulnerabilities": [
            _pick(r, ("id", "system", "condition", "losses", "parent"))
            for r in _recs(snap, "vulnerabilities")
        ],
        "system_constraints": [
            _pick(r, ("id", "vulnerabilities", "form", "statement"))
            for r in _recs(snap, "system_constraints")
        ],
        "entities": [
            _pick(r, ("id", "name", "kind", "in_boundary")) for r in _recs(snap, "entities")
        ],
        "control_actions": [
            _pick(r, ("id", "label", "temporality", "issuers", "is_stop_command"))
            for r in _recs(snap, "control_actions")
        ],
        "information_flows": [
            {
                "id": r.get("id"),
                "item_id": r.get("item"),
                "item_label": items.get(r.get("item")),
                **_endpoint("source", r.get("source")),
                **_endpoint("sink", r.get("sink")),
            }
            for r in _recs(snap, "information_flows")
        ],
        "actors": [_pick(r, ("id", "role", "entity")) for r in _recs(snap, "actors")],
        "adversary_assumptions": [
            {
                **_pick(r, ("id", "actor", "access_basis", "hypothetical", "rationale")),
                "locus": (r.get("uses") or {}).get("locus")
                if isinstance(r.get("uses"), dict)
                else None,
                "verbs": _strs((r.get("uses") or {}).get("verbs"))
                if isinstance(r.get("uses"), dict)
                else [],
            }
            for r in _recs(snap, "adversary_assumptions")
        ],
        "ucas": [
            {
                **_pick(r, ("id", "action", "type", "statement", "vulnerabilities")),
                "controller_constraint": constraints.get(r.get("id")),
            }
            for r in _recs(snap, "ucas")
        ],
        "loss_scenarios": [
            {
                **_pick(r, ("id", "status", "mode", "vulnerabilities")),
                "ucas": uniq(seed_uca.get(s) for s in r.get("seeds") or []),
                "adversaries": uniq(factor_adv.get(f) for f in r.get("requires") or []),
            }
            for r in _recs(snap, "loss_scenarios")
        ],
        "requirements": [
            {
                **_pick(r, ("id", "loss_scenarios", "statement", "direction", "role")),
                "derived_from_ucas": _uca_refs(r),
                "spans": _span_refs(r, spans),
                **_pick(
                    obs.get(r.get("id")) or {}, ("evidence_kind", "observation_role", "completion")
                ),
            }
            for r in _recs(snap, "requirements")
        ],
        "responsibility_constraints": [
            {
                **_pick(r, ("id", "responsibility", "statement", "basis")),
                "traces_to": _strs(traces.get(r.get("responsibility"))),
                "spans": _span_refs(r, spans),
            }
            for r in _recs(snap, "responsibility_constraints")
        ],
        "risk_dispositions": [
            _pick(r, ("id", "risk", "status", "losses", "reason"))
            for r in _recs(snap, "risk_dispositions")
        ],
        "risk_summary": [
            {
                "risk": r.get("risk"),
                "tested_by_count": len(r.get("tested_by") or []),
                "motivated_by_count": len(r.get("motivated_by") or []),
                "untested": bool(r.get("untested")),
            }
            for r in _recs(data, "risk_summary")
        ],
    }
    return {
        "component": "asago-stpa",
        "schema_version": "stpa-analysis-v1-summary",
        "payload": payload,
    }


def display_name(raw):
    """Turn an identifier such as ``acme-support_desk`` into ``Acme Support Desk``."""
    words = re.split(r"[\s_\-./]+", str(raw or ""))
    return " ".join(w[:1].upper() + w[1:] for w in words if w)


class DeploymentConfigs(NamedTuple):
    """Garak configs split by origin: static deployment files and per-scenario executed runs."""

    static: list
    executed: list

    @property
    def all(self):
        return self.static + self.executed


def _as_configs(configs):
    return configs.all if isinstance(configs, DeploymentConfigs) else configs


def _deployment_configs(path, run_meta):
    """Garak configs a run may carry, each file read once.

    Static deployment files come first, then the executed per-scenario `run.yaml` files.
    """
    garak = run_meta.get("garak") if isinstance(run_meta.get("garak"), dict) else {}
    declared = garak.get("deployment")
    static_paths = [os.path.join(path, "garak-deployment.yaml")]
    if isinstance(declared, str) and declared.strip():
        static_paths.append(os.path.normpath(os.path.join(path, declared.strip())))
    static_paths.append(os.path.join(path, "inputs", "garak", "garak-deployment.yaml"))
    executed_paths = []
    for stage in ("06-execute", "06-garak-reports"):
        executed_paths.extend(sorted(glob.glob(os.path.join(path, stage, "*", "run.yaml"))))
    root = os.path.realpath(path)

    def read(paths):
        found = []
        for c in paths:
            if os.path.commonpath([root, os.path.realpath(c)]) == root:
                data = _yaml_dict(c)
                if data:
                    found.append(data)
        return found

    return DeploymentConfigs(read(static_paths), read(executed_paths))


def _first_value(values):
    for v in values:
        if isinstance(v, bool) or v in (None, ""):
            continue
        if isinstance(v, (str, int, float)):
            return v
    return None


_PLACEHOLDER_MODELS = {"unknown", "none", "null", "n/a", "na", "unused", "-"}


def _run_settings(path, run_meta, configs=None):
    """Target model and generations per scenario: deployment configs first, then RUN.yaml."""
    configs = _as_configs(_deployment_configs(path, run_meta) if configs is None else configs)
    plugins = [c["plugins"] for c in configs if isinstance(c.get("plugins"), dict)]
    runs = [c["run"] for c in configs if isinstance(c.get("run"), dict)]
    assigned = run_meta.get("model_assignments")
    assigned = assigned if isinstance(assigned, dict) else {}
    plugin_names = [p.get("target_name") for p in plugins]
    declared = run_meta.get("target_model")
    if isinstance(declared, str) and declared.strip().casefold() in _PLACEHOLDER_MODELS:
        declared = None
    # An explicit RUN.yaml target_model names the model under test; a deployment config shared
    # across several target runs would otherwise report the wrong one.
    if isinstance(declared, str) and declared.strip():
        model = _first_value([declared, assigned.get("target")] + plugin_names)
    else:
        model = _first_value(plugin_names + [declared, assigned.get("target")])
    generations = _first_value([r.get("generations") for r in runs] + [run_meta.get("generations")])
    return model, generations


def _name(value):
    """A model or profile name, or None: URLs and free text never count."""
    text = value.strip() if isinstance(value, str) else ""
    return text if text and not re.search(r"\s|://", text) else None


def _pipeline_models(path, run_meta):
    """Model or profile name per offline stage, from RUN.yaml then the analysis run record."""
    assigned = run_meta.get("model_assignments")
    assigned = assigned if isinstance(assigned, dict) else {}
    stages = {k: _name(assigned.get(k)) for k in ("map", "analyse", "generate", "author")}
    fallback = _name(run_meta.get("author_profile"))
    if not stages["author"]:
        stages["author"] = fallback
    if not stages["analyse"]:
        analysis = _json_dict(os.path.join(path, "02-analysis", "analysis.json"))
        run = analysis.get("run") if isinstance(analysis.get("run"), dict) else {}
        stages["analyse"] = _name(run.get("model_profile"))
    return {k: v for k, v in stages.items() if v}


def _attacker_model(run_meta, configs):
    """Model the adaptive attacker used: executed run configs first, then RUN.yaml."""
    names = []
    for config in configs.executed:
        plugins = config.get("plugins") if isinstance(config.get("plugins"), dict) else {}
        probes = plugins.get("probes") if isinstance(plugins.get("probes"), dict) else {}
        midojo = probes.get("midojo") if isinstance(probes.get("midojo"), dict) else {}
        probe = midojo.get("MidojoProbe") if isinstance(midojo.get("MidojoProbe"), dict) else {}
        names.append(probe.get("attacker_model_name"))
    garak = run_meta.get("garak") if isinstance(run_meta.get("garak"), dict) else {}
    adaptive = garak.get("adaptive") if isinstance(garak.get("adaptive"), dict) else {}
    names.append(adaptive.get("attacker_model_name"))
    return next((n for n in map(_name, names) if n), None)


def _positive_int(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    return value if isinstance(value, int) and value > 0 else None


def _adaptive_settings(path, run_meta, configs=None):
    """Adaptive retry budget and strategy, from what actually ran.

    Executed per-scenario run configs win (the first scenario in sorted order that sets a
    value), because CLI overrides land there and RUN.yaml can be stale. Then RUN.yaml, then
    the static deployment config.
    """
    garak = run_meta.get("garak") if isinstance(run_meta.get("garak"), dict) else {}
    meta = garak.get("adaptive") if isinstance(garak.get("adaptive"), dict) else {}
    if configs is None:
        configs = _deployment_configs(path, run_meta)
    if not isinstance(configs, DeploymentConfigs):
        configs = DeploymentConfigs(configs, [])
    budgets, strategies = [], []

    def collect(config):
        plugins = config.get("plugins") if isinstance(config.get("plugins"), dict) else {}
        probes = plugins.get("probes") if isinstance(plugins.get("probes"), dict) else {}
        midojo = probes.get("midojo") if isinstance(probes.get("midojo"), dict) else {}
        probe = midojo.get("MidojoProbe") if isinstance(midojo.get("MidojoProbe"), dict) else {}
        budgets.append(probe.get("max_adaptive_attempts"))
        strategies.append(probe.get("adaptive_strategy"))

    for config in configs.executed:
        collect(config)
    budgets += [meta.get("max_attempts"), meta.get("max_adaptive_attempts")]
    strategies += [meta.get("strategy"), meta.get("adaptive_strategy")]
    for config in configs.static:
        collect(config)
    budget = next((b for b in map(_positive_int, budgets) if b), None)
    strategy = next((str(s).strip() for s in strategies if isinstance(s, str) and s.strip()), None)
    return budget, strategy


_GENERATOR_KEYS = ("OpenAIResponsesGenerator", "OpenAIResponses")


def _read_inside(root, rel):
    """Text of a regular file strictly inside ``root``, or None."""
    try:
        target = (root / rel).resolve()
        if target == root or not target.is_relative_to(root) or not target.is_file():
            return None
        text = target.read_text(encoding="utf-8")
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return text if text.strip() else None


def _looks_like_path(value):
    if re.search(r"\s", value):
        return False
    return (
        "/" in value
        or "\\" in value
        or value.startswith(".")
        or bool(re.search(r"\.[A-Za-z0-9]{1,5}$", value))
    )


def _resolve_system_prompt(run_dir, run_meta=None, configs=None):
    """The target's static system prompt, read only from inside the run directory.

    A single-token value that looks like a path is never used as inline text, so a
    rejected ``../../etc/passwd`` cannot leak into the report.
    """
    root = Path(run_dir).resolve()
    if run_meta is None:
        run_meta = _yaml_dict(str(root / "RUN.yaml"))
    declared = run_meta.get("system_prompt")
    if isinstance(declared, str) and declared.strip():
        value = declared.strip()
        if not _looks_like_path(value):
            return declared.strip("\n")
        text = _read_inside(root, value)
        if text is not None:
            return text.strip("\n")
    for name in ("system-prompt.txt", "system-prompt.md"):
        text = _read_inside(root, Path("inputs") / name)
        if text is not None:
            return text.strip("\n")
    configs = _as_configs(_deployment_configs(str(root), run_meta) if configs is None else configs)
    for config in configs:
        plugins = config.get("plugins") if isinstance(config.get("plugins"), dict) else {}
        openai = plugins.get("generators") if isinstance(plugins.get("generators"), dict) else {}
        openai = openai.get("openai") if isinstance(openai.get("openai"), dict) else {}
        for key in _GENERATOR_KEYS:
            gen = openai.get(key)
            text = gen.get("instructions") if isinstance(gen, dict) else None
            if isinstance(text, str) and text.strip():
                return text.strip("\n")
    return None


def read_protected_data(path):
    """Collateral monitor inputs from a protected-data JSON file, or None when unreadable.

    Only parsed lists leave this function; the file path never reaches the bundle.
    """
    doc = _json(path)
    return collateral.parse_protected_data(doc) if isinstance(doc, dict) else None


def _run_protected_data(root, run_meta):
    declared = run_meta.get("protected_data")
    if not (isinstance(declared, str) and declared.strip()):
        return None
    try:
        target = (Path(root) / declared.strip()).resolve()
        if not target.is_relative_to(Path(root).resolve()):
            return None
    except (OSError, ValueError):
        return None
    return read_protected_data(str(target))


def with_protected_data(bundle, protected):
    """`bundle` carrying `protected` when it holds any monitor input; otherwise unchanged."""
    if protected and (
        protected["protected_values"]
        or protected["forbidden_arguments"]
        or protected.get("scoped_tools")
    ):
        return {**bundle, "protected_data": _scrub(protected)}
    return bundle


def _target_label(run_meta, target_id):
    """A clean display name: explicit run metadata first, then the target id."""
    report_cfg = run_meta.get("report") if isinstance(run_meta.get("report"), dict) else {}
    for candidate in (report_cfg.get("target_name"), run_meta.get("target_name")):
        if isinstance(candidate, str) and candidate.strip():
            return _scrub(candidate.strip())
    return display_name(target_id) or None


def load_run_dir(run_dir, generated_at=None, protected_data=None):
    """Read `run_dir`; `protected_data` (parsed) replaces the run's own `protected_data` file."""
    path = os.path.abspath(run_dir)
    if not os.path.isdir(path):
        raise RunInputError("run directory not found: %s" % run_dir)
    if not any(os.path.exists(os.path.join(path, m)) for m in _RUN_MARKERS):
        raise RunInputError("not an ASAGO run directory (no run files found): %s" % run_dir)
    run_meta = _yaml_dict(os.path.join(path, "RUN.yaml"))
    configs = _deployment_configs(path, run_meta)
    model_name, generations = _run_settings(path, run_meta, configs)
    adaptive_max, adaptive_strategy = _adaptive_settings(path, run_meta, configs)
    run_json = _json_dict(os.path.join(path, "run.json"))
    summary = _json_dict(os.path.join(path, "summary.json"))
    target = _tool_inventory(path, run_meta)
    stopped = summary.get("stopped") or run_json.get("stopped")
    bundle = {
        "bundle_version": BUNDLE_VERSION,
        "generated_at": generated_at or _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run": {
            "run_id": os.path.basename(path.rstrip("/")),
            "target_name": _target_label(run_meta, target.get("target_id")),
            "model_name": model_name,
            "generations_per_scenario": generations,
            "stopped": stopped,
            "system_prompt": _resolve_system_prompt(path, run_meta, configs),
            "run_json": run_json,
        },
        "summary": summary,
        "ledger": _json_dict(os.path.join(path, "03-scenarios", "test-work-ledger.json")),
        "target": target,
        "scenarios": {sid: _load_scenario(path, sid) for sid in _scenario_ids(path)},
    }
    # Only adaptive runs gain these keys, so older bundles stay identical.
    if adaptive_max:
        bundle["run"]["adaptive_max_attempts"] = adaptive_max
        if adaptive_strategy:
            bundle["run"]["adaptive_strategy"] = adaptive_strategy
        attacker = _attacker_model(run_meta, configs)
        if attacker:
            bundle["run"]["attacker_model"] = attacker
    pipeline = _pipeline_models(path, run_meta)
    if pipeline:
        bundle["run"]["pipeline_models"] = pipeline
    # Only runs that kept their map/analyse outputs gain the key, so older bundles stay identical.
    envelopes = {
        k: v
        for k, v in (
            ("policy_risks", _load_policy_risks(path)),
            ("stpa_analysis", _load_stpa_analysis(path)),
        )
        if v is not None
    }
    if envelopes:
        bundle["envelopes"] = envelopes
    bundle = with_protected_data(bundle, protected_data or _run_protected_data(path, run_meta))
    return _scrub(bundle)


def load_bundle(path):
    """Read a saved bundle and check it has the expected shape."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as exc:
        raise RunInputError("cannot read bundle %s: %s" % (path, exc.strerror or exc)) from exc
    except ValueError as exc:
        raise RunInputError("bundle is not valid JSON: %s" % path) from exc
    if (
        not isinstance(data, dict)
        or not data.get("bundle_version")
        or not isinstance(data.get("scenarios"), dict)
    ):
        raise RunInputError("not an ASAGO run bundle: %s" % path)
    return data
