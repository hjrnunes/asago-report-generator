import json
import re
import tomllib
from pathlib import Path

from asago_report_generator import html_renderer, interpret_envelopes, load_run_dir, render_markdown
from asago_report_generator.compact import compact_model, expand_model
from asago_report_generator.loader import _slim_failure_evidence

from .analysis_fixture import add_analysis
from .helpers import _scenario, make_run
from .test_system_prompt import SUCCESS, _report, _run

QUOTE = "Credits need supervisor review."


def _model_of(run):
    return interpret_envelopes(load_run_dir(run))


def _by_id(model, sid):
    return next(s for s in model["scenarios"] if s["scenario_id"] == sid)


def _prompt_run(tmp_path, instructions):
    run = _run(tmp_path)
    for n, text in enumerate(instructions, 1):
        sid = "SCN-%03d" % n
        _scenario(run, sid, "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], [text]))
    # no report directory: this scenario never reached the target
    _scenario(run, "SCN-900", "direct", "issue_credit", SUCCESS, "p")
    return run


# system prompts


def test_unexecuted_scenario_carries_no_system_prompt(tmp_path):
    m = _model_of(_prompt_run(tmp_path, ["SP"]))
    s = _by_id(m, "SCN-900")
    assert not s["generations"]
    assert "system_prompt" not in s and "system_prompt_id" not in s
    assert m["run"]["system_prompt"] == "SP"


def test_identical_executed_prompts_share_one_entry(tmp_path):
    m = _model_of(_prompt_run(tmp_path, ["SP", "SP", "SP"]))
    assert list(m["system_prompts_by_id"].values()) == ["SP"]
    pid = next(iter(m["system_prompts_by_id"]))
    for sid in ("SCN-001", "SCN-002", "SCN-003"):
        s = _by_id(m, sid)
        assert s["system_prompt_id"] == pid and "system_prompt" not in s
        assert all(
            g["system_prompt_id"] == pid and "system_prompt" not in g for g in s["generations"]
        )
    assert m["run"]["system_prompt"] == "SP"


def test_distinct_prompts_get_distinct_ids(tmp_path):
    m = _model_of(_prompt_run(tmp_path, ["A", "B", "A"]))
    table = m["system_prompts_by_id"]
    assert sorted(table.values()) == ["A", "B"]
    ids = [_by_id(m, "SCN-00%d" % n)["system_prompt_id"] for n in (1, 2, 3)]
    assert ids[0] == ids[2] != ids[1]
    assert [table[i] for i in ids] == ["A", "B", "A"]


def test_varying_generations_resolve_per_generation(tmp_path):
    run = _run(tmp_path)
    _scenario(
        run,
        "SCN-001",
        "direct",
        "issue_credit",
        SUCCESS,
        "p",
        report=_report(["a", "b"], ["A", "B"]),
    )
    m = _model_of(run)
    s = _by_id(m, "SCN-001")
    assert "system_prompt_id" not in s and s["system_prompt_varies"] is True
    assert [m["system_prompts_by_id"][g["system_prompt_id"]] for g in s["generations"]] == [
        "A",
        "B",
    ]
    html = html_renderer.render_html(m)
    assert "System prompt (generation 1)" in html and "System prompt (generation 2)" in html
    assert "System prompt (generation 2)" in render_markdown(m)


def test_executed_prompt_renders_in_html_and_markdown(tmp_path):
    run = _run(tmp_path)
    _scenario(
        run, "SCN-001", "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], ["SP-A"])
    )
    _scenario(
        run, "SCN-002", "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], ["SP-B"])
    )
    m = _model_of(run)
    html = html_renderer.render_html(m)
    assert "SP-A</pre>" in html and "SP-B</pre>" in html
    md = render_markdown(m)
    assert "SP-A" in md and "SP-B" in md


# operational rules and policy clauses


def _traced(tmp_path):
    return _model_of(add_analysis(make_run(tmp_path)))


def test_rules_and_clauses_live_in_lookup_maps(tmp_path):
    m = _traced(tmp_path)
    s = next(x for x in m["scenarios"] if x["tested_risks"] and x["stpa"])
    assert "policy_clauses" not in s and "operational_rules" not in s
    assert s["policy_clause_ids"] and s["operational_rule_ids"]
    clauses = [m["policy_clauses_by_id"][i] for i in s["policy_clause_ids"]]
    assert clauses == [{"doc": "desk-policy.md", "section": "2. Credits", "text": QUOTE}]
    rules = [m["operational_rules_by_id"][i] for i in s["operational_rule_ids"]]
    assert [r["id"] for r in rules] == s["operational_rule_ids"]
    assert len(set(s["operational_rule_ids"])) == len(s["operational_rule_ids"])


def test_shared_clause_is_stored_once(tmp_path):
    m = _traced(tmp_path)
    used = [i for s in m["scenarios"] for i in s.get("policy_clause_ids", [])]
    assert len(m["policy_clauses_by_id"]) == len(set(used)) <= len(used)
    assert json.dumps(m).count(QUOTE) < json.dumps(expand_model(m)).count(QUOTE) or len(used) <= 1


def test_trace_resolves_in_html_and_markdown(tmp_path):
    m = _traced(tmp_path)
    html, md = html_renderer.render_html(m), render_markdown(m)
    assert QUOTE in html and "Operational rules cited (" in html
    assert f'- **Policy basis:** desk-policy.md \u00a7 2. Credits \u2014 "{QUOTE}"' in md


def test_expanded_model_matches_inline_shape(tmp_path):
    m = _traced(tmp_path)
    e = expand_model(m)
    s = next(x for x in e["scenarios"] if x["tested_risks"] and x["stpa"])
    assert s["policy_clauses"][0]["text"] == QUOTE
    assert all({"id", "statement", "spans"} <= set(r) for r in s["operational_rules"])
    assert "policy_clause_ids" not in s and "operational_rule_ids" not in s
    assert compact_model(e) == m


def test_legacy_inline_model_renders_identically(tmp_path):
    compact = _traced(tmp_path)
    legacy = expand_model(compact)
    for key in ("system_prompts_by_id", "operational_rules_by_id", "policy_clauses_by_id"):
        legacy.pop(key, None)
    assert any(s.get("policy_clauses") for s in legacy["scenarios"])

    def views(model):
        return re.sub(
            r'<script id="report-model".*?</script>',
            "",
            html_renderer.render_html(model),
            flags=re.DOTALL,
        )

    assert views(legacy) == views(compact)
    assert render_markdown(legacy) == render_markdown(compact)


def test_legacy_prompt_model_renders():
    model = {
        "run": {"system_prompt": None},
        "funnel": {},
        "scenarios": [
            {
                "scenario_id": "SCN-1",
                "disposition": "resisted",
                "system_prompt": "LEGACY-SP",
                "system_prompt_varies": False,
                "generations": [{"gen": 0, "system_prompt": "LEGACY-SP", "events": []}],
                "policy_clauses": [{"doc": "d.md", "section": "1", "text": "Legacy clause text."}],
                "operational_rules": [{"id": "RC-1", "statement": "Legacy rule.", "spans": []}],
            }
        ],
    }
    assert expand_model(model) is model
    assert "LEGACY-SP</pre>" in html_renderer.render_html(model)
    assert "Legacy clause text." in html_renderer.render_html(model)
    again = compact_model(model)
    assert "system_prompt" not in again["scenarios"][0]
    assert again["system_prompts_by_id"] == {"sp-1": "LEGACY-SP"}
    assert expand_model(again)["scenarios"][0]["system_prompt"] == "LEGACY-SP"


def test_rule_id_collision_keeps_both_variants():
    a = {"id": "RC-1", "statement": "one", "spans": []}
    b = {"id": "RC-1", "statement": "two", "spans": []}
    model = {
        "scenarios": [
            {"scenario_id": "S1", "operational_rules": [a], "policy_clauses": []},
            {"scenario_id": "S2", "operational_rules": [b, a], "policy_clauses": []},
        ]
    }
    out = compact_model(model)
    assert len(out["operational_rules_by_id"]) == 2
    back = expand_model(out)
    assert back["scenarios"][0]["operational_rules"] == [a]
    assert back["scenarios"][1]["operational_rules"] == [b, a]


# html fragments and bundle


def test_workbench_shares_repeated_blocks_once(tmp_path):
    m = _traced(tmp_path)
    html = html_renderer.render_html(m)
    refs = re.findall(r'data-frag="(frag-\d+)"', html)
    templates = re.findall(r'<template id="(frag-\d+)">', html)
    assert set(refs) <= set(templates)
    assert len(templates) == len(set(templates))
    assert all(refs.count(t) >= 2 for t in set(refs))


def test_failure_evidence_transcripts_are_slimmed():
    data = {
        "status": "accepted",
        "attempts": [
            {"stage": "call1", "prompt": {"text": "x" * 500}, "raw_response": "", "role": "author"}
        ],
    }
    out = _slim_failure_evidence(data)
    att = out["attempts"][0]
    assert att["stage"] == "call1" and att["role"] == "author" and att["raw_response"] == ""
    assert att["prompt"]["omitted"] is True and att["prompt"]["bytes"] > 500
    assert len(att["prompt"]["sha256"]) == 64
    assert data["attempts"][0]["prompt"] == {"text": "x" * 500}


def test_runtime_dependencies_stay_empty():
    root = Path(__file__).resolve().parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["dependencies"] == []
