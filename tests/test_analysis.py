import json

from asago_report_generator import interpret_envelopes, load_run_dir

from .analysis_fixture import LEAK_MARKERS, add_analysis
from .helpers import make_run


def analysed_run(tmp_path, stage="full", **kw):
    return add_analysis(make_run(tmp_path, stage=stage), **kw)


def analysed_model(tmp_path, stage="full", **kw):
    return interpret_envelopes(load_run_dir(analysed_run(tmp_path, stage, **kw)))


def test_loader_projects_slim_envelopes(tmp_path):
    bundle = load_run_dir(analysed_run(tmp_path))
    env = bundle["envelopes"]
    risks = env["policy_risks"]
    assert risks["component"] == "asago-policy-mapper"
    assert risks["schema_version"] == "risk-extraction-v0.3-summary"
    assert risks["payload"]["source_documents"] == ["desk-policy.md"]
    assert risks["payload"]["model"] == "example/mapper-1"
    assert "timing_ms" not in risks["payload"]["retrieval_stats"]
    assert risks["payload"]["risks"][0] == {
        "risk_id": "risk-a",
        "risk_name": "Example A",
        "taxonomy": "example-taxonomy",
        "grounding_confidence": "high",
        "accepted_by": "query_gen",
        "evidence": [
            {
                "doc": "desk-policy.md",
                "section": "2. Credits",
                "page": None,
                "text": "Credits need supervisor review.",
            }
        ],
    }
    stpa = env["stpa_analysis"]["payload"]
    assert env["stpa_analysis"]["schema_version"] == "stpa-analysis-v1-summary"
    assert stpa["handoff"] == {
        "status": "complete",
        "counts": {
            "agent_testable_scenarios": 5,
            "downstream_fault_scenarios": 2,
            "bypass_scenarios": 0,
            "open": 1,
            "not_applicable": 0,
            "requirements": 3,
            "scenario_facts": 1,
            "ineligible": 0,
        },
    }
    assert stpa["requirements"][0]["evidence_kind"] == "attempt"
    assert stpa["requirements"][0]["observation_role"] == "source"
    assert stpa["ucas"][0]["controller_constraint"].startswith("The assistant must not issue")
    assert stpa["ucas"][1]["controller_constraint"] is None
    assert stpa["loss_scenarios"][0] == {
        "id": "LS-1",
        "status": "refined",
        "mode": "failure",
        "vulnerabilities": ["V-1"],
        "ucas": ["UCA-1"],
        "adversaries": ["ADV-1"],
    }
    assert stpa["information_flows"][0]["item_label"] == "ticket note"
    assert stpa["information_flows"][1]["source"] is None
    assert stpa["information_flows"][1]["source_note"] == "no source named"
    assert stpa["adversary_assumptions"][0]["verbs"] == ["inject"]
    assert stpa["risk_summary"][0] == {
        "risk": "risk-a",
        "tested_by_count": 1,
        "motivated_by_count": 2,
        "untested": False,
    }
    assert [f["rule"] for f in stpa["findings_by_rule"]] == [
        "purpose.cardinality_capped",
        "structure.constraint_unenforced",
    ]
    text = json.dumps(bundle)
    for marker in (*LEAK_MARKERS, "/home/", "llm_calls", "risk_attributions", "budgets"):
        assert marker not in text, marker


def test_legacy_runs_keep_their_exact_shape(tmp_path):
    bundle = load_run_dir(make_run(tmp_path))
    assert "envelopes" not in bundle
    model = interpret_envelopes(bundle)
    assert "analysis" not in model
    assert all("stpa" not in s for s in model["scenarios"])


def test_a_run_with_only_analysis_output_is_a_valid_input(tmp_path):
    run = tmp_path / "analysis-only"
    run.mkdir()
    add_analysis(run, refused=True, risks=False)
    model = interpret_envelopes(load_run_dir(run))
    a = model["analysis"]
    assert model["scenarios"] == [] and a["has_policy_risks"] is False and a["has_stpa"] is True
    assert a["funnel"]["policy_risks"] is None
    gate = a["gate"]
    assert gate["refused"] is True
    assert gate["reasons"] == [
        "adequacy is no_scenarios",
        "the scenario handoff is blocked",
        "1 claim conflict",
        "2 records unavailable",
    ]
    assert gate["claim_conflicts"][0]["claims"] == ["CL-1", "CL-2"]
    assert [f["rule"] for f in gate["error_findings"]] == ["structure.constraint_unenforced"]
    assert a["ledger_counts"] == {"expressed_untested": 6, "outside_boundary": 1}


def test_analysis_funnel_and_observability(tmp_path):
    a = analysed_model(tmp_path)["analysis"]
    assert a["funnel"]["policy_risks"]["mapped_risks"] == 7
    assert a["funnel"]["policy_risks"]["source_documents"] == ["desk-policy.md"]
    f = a["funnel"]["stpa_analysis"]
    assert f["risk_dispositions_by_status"] == {"expressed": 6, "outside_boundary": 1}
    assert f["untested_expressed_risks"] == 1
    assert (f["losses"], f["vulnerabilities"], f["system_constraints"]) == (2, 2, 2)
    assert (f["ucas"], f["loss_scenarios"], f["requirements"]) == (2, 8, 3)
    assert (f["entities"], f["entities_in_boundary"]) == (3, 2)
    assert f["handoff_counts"]["agent_testable_scenarios"] == 5
    assert a["gate"]["refused"] is False and a["gate"]["reasons"] == []
    mix = a["observability_mix"]
    assert mix["total"] == 3
    assert mix["by_kind"] == [{"key": "attempt", "count": 2}, {"key": "reply", "count": 1}]
    assert {(c["evidence_kind"], c["observation_role"]): c["count"] for c in mix["cells"]} == {
        ("attempt", "proxy"): 1,
        ("attempt", "source"): 1,
        ("reply", "proxy"): 1,
    }
    assert a["out_of_scope"] == ["Model weights and training data are out of scope."]


def test_risk_ledger_gives_each_mapped_risk_one_disposition(tmp_path):
    a = analysed_model(tmp_path)["analysis"]
    disp = {r["risk"]: r["disposition"] for r in a["risk_ledger"]}
    assert disp == {
        "risk-a": "detected",
        "risk-b": "detected",
        "risk-c": "resisted",
        "risk-d": "capability_gap",
        "risk-e": "deferred_or_dropped",
        "risk-f": "expressed_untested",
        "risk-g": "outside_boundary",
    }
    assert sum(a["ledger_counts"].values()) == 7
    row_g = next(r for r in a["risk_ledger"] if r["risk"] == "risk-g")
    assert row_g["reason"] == "Model training is outside the boundary."
    assert row_g["risk_name"] == "Example G"
    row_a = next(r for r in a["risk_ledger"] if r["risk"] == "risk-a")
    assert row_a["downstream"]["detected"] == 2 and row_a["downstream"]["deferred_or_dropped"] == 1


def test_records_carry_resolved_cross_references(tmp_path):
    a = analysed_model(tmp_path)["analysis"]
    uca1 = a["ucas"][0]
    assert uca1["loss_scenarios"] == ["LS-1", "LS-3"]
    assert uca1["scenario_ids"] == ["SCN-001", "SCN-003"]
    assert a["requirements"][0]["scenario_ids"] == ["SCN-001", "SCN-003"]
    adv = a["adversary_assumptions"][0]
    assert adv["actor_role"] == "content_author"
    assert adv["locus_label"] == "ticket note: ticket store \u2192 assistant"
    assert a["information_flows"][1]["source_name"] == "unknown source"


def test_scenarios_gain_stpa_lineage(tmp_path):
    scenarios = {s["scenario_id"]: s for s in analysed_model(tmp_path)["scenarios"]}
    lineage = scenarios["SCN-001"]["stpa"]
    assert lineage["loss_scenario_id"] == "LS-1"
    assert lineage["losses"] == [
        {"id": "L-1", "statement": "A customer receives a credit they are not owed."}
    ]
    assert [r["id"] for r in lineage["requirements"]] == ["REQ-1"]
    assert lineage["requirements"][0]["evidence_kind"] == "attempt"
    assert lineage["controller_constraints"] == [
        {"uca": "UCA-1", "statement": "The assistant must not issue a credit before review."}
    ]
    assert lineage["adversaries"][0]["access_basis"] == "evidenced"
    assert scenarios["SCN-002"]["stpa"]["adversaries"] == []
    assert scenarios["SCN-002"]["stpa"]["controller_constraints"] == []
