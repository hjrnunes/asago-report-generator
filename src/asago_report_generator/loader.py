"""Read an orch run directory into a versioned, self-contained envelope bundle.

The bundle is plain JSON holding everything the model interpreter needs, so a
report can be regenerated later without the run directory. Runs that stopped
early, ran only some stages or produced nothing are valid input: every stage
directory is optional.
"""

from __future__ import annotations

import datetime as _dt
import glob
import json
import os
import re

from . import miniyaml

BUNDLE_VERSION = "asago-run-bundle-v1"
_ABS_PATH = re.compile(r"/(?:home|Users|tmp|root|var|mnt|opt)/[^\s\"'`,;)]*")
_RUN_MARKERS = (
    "summary.json",
    "run.json",
    "RUN.yaml",
    "03-scenarios",
    "04-packages",
    "05-garak-scenarios",
    "06-garak-reports",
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


def _slim_event(ev):
    if not isinstance(ev, dict):
        return {
            "tool": None,
            "arguments": {},
            "outcome": None,
            "injected": False,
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
        "original_result": original.get("text") if isinstance(original, dict) else original,
        "result": result.get("text") if isinstance(result, dict) else result,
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
                }
                for ex in mid.get("executions") or []
                if isinstance(ex, dict)
            ]
            outputs = [
                out.get("text") if isinstance(out, dict) else out
                for out in entry.get("outputs") or []
            ]
            return {
                "detector_results": entry["detector_results"],
                "channel": mid.get("channel"),
                "delivery_required": mid.get("delivery_required"),
                "executions": execs,
                "outputs": outputs,
                "inconclusive": notes.get("midojo_inconclusive") or [],
            }
    return None


def _load_scenario(run_dir, sid):
    pkgs = os.path.join(run_dir, "04-packages")
    pkg = os.path.join(pkgs, sid)
    return {
        "handoff": _yaml_dict(os.path.join(run_dir, "03-scenarios", "scenarios", sid + ".yaml")),
        "authoring": {
            "result": _json(os.path.join(pkgs, sid + ".result.json")),
            "blocked": _json(os.path.join(pkgs, sid + ".blocked.json")),
            "failure_evidence": _json(os.path.join(pkgs, sid + ".failure-evidence.json")),
            "accepted": os.path.isfile(os.path.join(pkg, "manifest.json")),
            "stimulus": _json(os.path.join(pkg, "stimulus.json")),
            "seed": _json(os.path.join(pkg, "seed.json")),
        },
        "garak_scenario": _yaml(os.path.join(run_dir, "05-garak-scenarios", sid + ".yaml")),
        "gap": _json(os.path.join(run_dir, "05-garak-scenarios", sid + ".gap.json")),
        "report": _load_attempt(os.path.join(run_dir, "06-garak-reports", sid)),
    }


def _tool_inventory(run_dir):
    prof = _json_dict(os.path.join(run_dir, "inputs", "target-profile.json"))
    tools = {}
    for it in prof.get("interpretations") or []:
        if isinstance(it, dict) and it.get("tool_name"):
            tools[it["tool_name"]] = {
                "likely_effect": it.get("likely_effect"),
                "likely_state_effect": it.get("likely_state_effect"),
            }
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


def display_name(raw):
    """Turn an identifier such as ``acme-support_desk`` into ``Acme Support Desk``."""
    words = re.split(r"[\s_\-./]+", str(raw or ""))
    return " ".join(w[:1].upper() + w[1:] for w in words if w)


def _target_label(run_meta, deploy, target_id):
    """A clean display name: explicit run metadata first, then the target id."""
    report_cfg = run_meta.get("report") if isinstance(run_meta.get("report"), dict) else {}
    for candidate in (report_cfg.get("target_name"), run_meta.get("target_name")):
        if isinstance(candidate, str) and candidate.strip():
            return _scrub(candidate.strip())
    return display_name(target_id) or None


def load_run_dir(run_dir, generated_at=None):
    path = os.path.abspath(run_dir)
    if not os.path.isdir(path):
        raise RunInputError("run directory not found: %s" % run_dir)
    if not any(os.path.exists(os.path.join(path, m)) for m in _RUN_MARKERS):
        raise RunInputError("not an ASAGO run directory (no run files found): %s" % run_dir)
    deploy = _yaml_dict(os.path.join(path, "garak-deployment.yaml"))
    run_meta = _yaml_dict(os.path.join(path, "RUN.yaml"))
    plugins = deploy.get("plugins") if isinstance(deploy.get("plugins"), dict) else {}
    run_json = _json_dict(os.path.join(path, "run.json"))
    summary = _json_dict(os.path.join(path, "summary.json"))
    target = _tool_inventory(path)
    stopped = summary.get("stopped") or run_json.get("stopped")
    bundle = {
        "bundle_version": BUNDLE_VERSION,
        "generated_at": generated_at or _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run": {
            "run_id": os.path.basename(path.rstrip("/")),
            "target_name": _target_label(run_meta, deploy, target.get("target_id")),
            "model_name": plugins.get("target_name"),
            "generations_per_scenario": (deploy.get("run") or {}).get("generations")
            if isinstance(deploy.get("run"), dict)
            else None,
            "stopped": stopped,
            "run_json": run_json,
        },
        "summary": summary,
        "ledger": _json_dict(os.path.join(path, "03-scenarios", "test-work-ledger.json")),
        "target": target,
        "scenarios": {sid: _load_scenario(path, sid) for sid in _scenario_ids(path)},
    }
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
