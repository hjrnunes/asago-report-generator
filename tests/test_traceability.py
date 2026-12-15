import json
import re

from asago_report_generator import html_renderer, interpret_envelopes, load_run_dir, render_markdown
from asago_report_generator.analysis_model import _dedup_clauses
from asago_report_generator.compact import expand_model

from .analysis_fixture import LEAK_MARKERS, add_analysis
from .helpers import make_run

QUOTE = "Credits need supervisor review."
PATHS = ("/home/", "/Users/", "runs/targets")


def build(tmp_path, mutate=None):
    run = add_analysis(make_run(tmp_path))
    if mutate:
        mutate(run)
    return interpret_envelopes(load_run_dir(run))


def edit_json(path, fn):
    data = json.loads(path.read_text())
    fn(data)
    path.write_text(json.dumps(data))


def outputs(m):
    return html_renderer.render_html(m), render_markdown(m), json.dumps(m)


def view(html, key):
    start = html.index(f'id="view-{key}"')
    end = html.find('<section class="view"', start)
    return html[start : end if end > 0 else len(html)]


def test_loader_keeps_basenames_only_and_resolves_cited_spans(tmp_path):
    bundle = load_run_dir(add_analysis(make_run(tmp_path)))
    text = json.dumps(bundle)
    assert not any(p in text for p in PATHS)
    stpa = bundle["envelopes"]["stpa_analysis"]["payload"]
    assert stpa["responsibility_constraints"] == [
        {
            "id": "RC-1",
            "responsibility": "R-1",
            "statement": "Issue a credit only after supervisor review.",
            "basis": "source",
            "traces_to": ["SC-1"],
            "spans": [{"id": "SP-2", "text": QUOTE}],
        }
    ]
    req = stpa["requirements"][0]
    assert [s["id"] for s in req["spans"]] == ["SP-1", "SP-2"]
    assert req["derived_from_ucas"] == ["UCA-1"]
    assert stpa["losses"][0]["from_risks"] == ["risk-a"]
    assert "SPAN-TEXT-SHOULD-NOT-LEAK" not in text


def test_dedup_clauses_collapses_repeats_and_drops_empty():
    c = {"doc": "p.md", "section": "2", "text": "same"}
    out = _dedup_clauses([c, dict(c), {"doc": "p.md", "section": "", "text": ""}, "junk"])
    assert out == [c]


def test_policy_sections_roll_up_risks_and_counts(tmp_path):
    m = build(tmp_path)
    (sec,) = m["policy_sections"]
    assert (sec["doc"], sec["section"]) == ("desk-policy.md", "2. Credits")
    assert sec["risk_ids"] == ["risk-a", "risk-b", "risk-c", "risk-d", "risk-e", "risk-f"]
    assert sec["clauses"] == [{"doc": "desk-policy.md", "section": "2. Credits", "text": QUOTE}]
    assert set(sec["counts"]) == {
        "detected",
        "resisted",
        "inconclusive",
        "not_executed",
        "capability_gap",
    }
    ledger = {r["risk"]: r["disposition"] for r in m["analysis"]["risk_ledger"]}
    assert sum(sec["counts"].values()) == sum(
        1 for r in sec["risk_ids"] if ledger[r] in sec["counts"]
    )


def test_policy_sections_sort_naturally(tmp_path):
    def mutate(run):
        def fn(d):
            for r, sec in zip(d["risks"], ["10. B", "2. A", "2. A", "1. Z", "10. B", "3. Q", ""]):
                r["evidence"] = [{"document": "/x/p.md", "section": sec, "text": "t " + sec}]

        edit_json(run / "01-risks" / "risks.json", fn)

    m = build(tmp_path, mutate)
    assert [s["section"] for s in m["policy_sections"]] == ["", "1. Z", "2. A", "3. Q", "10. B"]


def test_loss_clauses_are_deduplicated_across_from_risks(tmp_path):
    def mutate(run):
        def fn(d):
            d["snapshot"]["losses"][0]["from_risks"] = ["risk-a", "risk-b", "risk-c"]

        edit_json(run / "02-analysis" / "analysis.json", fn)

    loss = build(tmp_path, mutate)["analysis"]["losses"][0]
    assert loss["policy_clauses_raw"] == 3
    assert len(loss["policy_clauses"]) == 1


def test_operational_rules_link_constraint_to_spans_and_scenarios(tmp_path):
    m = build(tmp_path)
    (rule,) = m["operational_rules"]
    assert rule["id"] == "RC-1" and rule["spans"] == [{"id": "SP-2", "text": QUOTE}]
    # R-1 issues both control actions but traces only to SC-1, which addresses V-1 (UCA-1).
    assert rule["uca_ids"] == ["UCA-1"]
    assert rule["requirement_ids"] == ["REQ-1"]
    assert rule["scenario_ids"] and rule["scenario_ids"] == [s["id"] for s in rule["scenarios"]]
    assert all(s["disposition"] for s in rule["scenarios"])


def test_responsibility_without_traces_governs_every_issued_uca(tmp_path):
    def mutate(run):
        def fn(d):
            d["snapshot"]["responsibilities"][0]["traces_to"] = []

        edit_json(run / "02-analysis" / "analysis.json", fn)

    (rule,) = build(tmp_path, mutate)["operational_rules"]
    assert rule["uca_ids"] == ["UCA-1", "UCA-2"]


def test_scenarios_carry_clauses_evidence_and_rules(tmp_path):
    m = expand_model(build(tmp_path))
    s = next(x for x in m["scenarios"] if x["tested_risks"] and x["stpa"])
    assert s["policy_clauses"] == [
        {"doc": "desk-policy.md", "section": "2. Credits", "text": QUOTE}
    ]
    assert "policy_risk_evidence" not in s
    ev = m["risk_evidence_by_id"][s["tested_risks"][0]]
    assert ev["evidence"] and ev["accepted_by"] in ("query_gen", "expansion")
    ids = [r["id"] for r in s["operational_rules"]]
    assert len(ids) == len(set(ids))
    assert any(i.startswith(("REQ-", "RC-")) for i in ids)


def test_html_discloses_trace_in_every_view(tmp_path):
    m = build(tmp_path)
    html = html_renderer.render_html(m)
    an, wb = view(html, "analysis"), view(html, "workbench")
    assert "Policy sections \u2192 risks" in an and "Operational rules and constraints (RC-*)" in an
    assert an.index("an-policy-sections") < an.index('data-an-rows="ledger"')
    assert an.index("an-rules") > an.index('id="an-losses"')
    assert "1 clause \u00b7 expanded" in an or "1 clause \u00b7 direct" in an
    assert "1 policy clause" in an
    assert 'data-goto-item="SCN-001"' in an[an.index("an-rules") :]
    assert "desk-policy.md \u00a7 2. Credits" in wb and QUOTE in wb
    assert "Operational rules cited (" in wb and "RC-1" in wb
    assert 'class="more risk-ev"' in wb


def test_brief_card_and_markdown_cite_policy_for_a_detection(tmp_path):
    m = build(tmp_path)
    detected = [s for s in m["scenarios"] if s["disposition"] == "detected"]
    assert detected
    html, md, _ = outputs(m)
    assert "Policy clauses cited" in view(html, "brief")
    assert "Operational rules cited" in view(html, "brief")
    assert f'- **Policy basis:** desk-policy.md \u00a7 2. Credits \u2014 "{QUOTE}"' in md
    rule_lines = [ln for ln in md.splitlines() if ln.startswith("- **Operational rule:**")]
    assert rule_lines and all(f'"{QUOTE}"' in ln for ln in rule_lines)
    matrix = md.split("## Policy risk coverage matrix", 1)[1].split("##", 1)[0]
    assert "| Risk | Policy section |" in matrix
    assert "desk-policy.md \u00a7 2. Credits" in matrix


def test_no_path_leaks_anywhere(tmp_path):
    m = build(tmp_path)
    for out in outputs(m):
        assert not any(p in out for p in PATHS)
        assert not any(x in out for x in LEAK_MARKERS)


def test_absent_evidence_spans_and_constraints_degrade_gracefully(tmp_path):
    def mutate(run):
        def risks(d):
            for r in d["risks"]:
                r.pop("evidence", None)
                r.pop("accepted_by", None)

        def stpa(d):
            s = d["snapshot"]
            s.pop("spans")
            s.pop("responsibility_constraints")
            s["losses"][0].pop("from_risks")
            for r in s["requirements"]:
                r.pop("evidence", None)

        edit_json(run / "01-risks" / "risks.json", risks)
        edit_json(run / "02-analysis" / "analysis.json", stpa)

    m = build(tmp_path, mutate)
    assert m["policy_sections"] == [] and m["operational_rules"] == []
    html, md, _ = outputs(m)
    assert "Policy sections" not in html and "Operational rules and constraints" not in html
    assert "Policy basis" not in md and "Operational rule:" not in md
    assert "| risk-a | \u2014 |" in md


def test_documented_path_in_evidence_document_is_reduced_to_basename(tmp_path):
    def mutate(run):
        def fn(d):
            d["risks"][0]["evidence"] = [{"document": "", "section": "S", "text": "q"}]
            d["risks"][1]["evidence"] = [{"document": None, "text": "only text"}]

        edit_json(run / "01-risks" / "risks.json", fn)

    m = build(tmp_path, mutate)
    row = {r["risk"]: r for r in m["analysis"]["risk_ledger"]}
    assert row["risk-a"]["evidence"][0]["doc"] == ""
    assert row["risk-b"]["evidence"][0]["section"] == ""
    assert not re.search(r"/home/|/Users/", json.dumps(m))
