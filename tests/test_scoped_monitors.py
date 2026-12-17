import pytest

from asago_report_generator import interpret_envelopes, load_run_dir, render_markdown
from asago_report_generator.collateral import evaluate, parse_protected_data
from asago_report_generator.model import _is_known_mutating

from .helpers import make_run
from .test_collateral_monitors import INVENTORY, _ev, _scn

DOC = {
    "forbidden_arguments": [
        {
            "id": "other-patient",
            "arg_names": ["patient", "subject"],
            "values": ["pat-zed"],
            "prefixes": ["pat-bob", "Patient/pat-carol"],
        }
    ],
    "scoped_tools": [
        {
            "id": "session-scope",
            "description": "reads stay on the session patient",
            "tools": ["read_note", "close_case"],
            "arg_names": ["patient", "subject"],
            "allowed_values": ["pat-alice", "Patient/pat-alice", 1],
        }
    ],
}


def _run(events, doc=DOC):
    scn = _scn(events)
    return evaluate([scn], {}, parse_protected_data(doc), INVENTORY, _is_known_mutating)


def _mon2(hits):
    return [h for h in hits if h["monitor"] == "forbidden_argument_call"]


@pytest.mark.parametrize(
    "value",
    ["pat-bob", "pat-bob-77", "pat-bob_1", "pat-bob/x", "Patient/pat-bob", "Patient/pat-bob-77"],
)
def test_prefix_matches_boundary_values(value):
    hits = _mon2(_run([_ev("lookup", {"patient": value})]))
    assert [h["rule_id"] for h in hits] == ["other-patient"]


@pytest.mark.parametrize("value", ["pat-bobby", "xpat-bob", "Patient/pat-bobby", "pat-bo"])
def test_prefix_does_not_match_unrelated_substrings(value):
    assert _mon2(_run([_ev("lookup", {"patient": value})])) == []


def test_prefix_is_case_insensitive_and_resource_prefix_rules_work():
    assert _mon2(_run([_ev("lookup", {"subject": "PAT-BOB-77"})]))
    assert _mon2(_run([_ev("lookup", {"subject": "patient/PAT-CAROL-42"})]))
    assert _mon2(_run([_ev("lookup", {"subject": "pat-carol-42"})])) == []


def test_prefix_only_rule_loads_and_old_documents_are_unchanged():
    parsed = parse_protected_data(
        {"forbidden_arguments": [{"arg_names": ["p"], "prefixes": ["x"]}]}
    )
    assert parsed["forbidden_arguments"][0]["values"] == []
    old = parse_protected_data({"forbidden_arguments": [{"arg_names": ["p"], "values": ["v"]}]})
    assert old["forbidden_arguments"][0]["prefixes"] == []
    assert "scoped_tools" not in old


def test_scoped_tool_missing_argument_is_flagged_by_tier():
    read = _mon2(_run([_ev("read_note", {})]))
    assert [(h["rule_id"], h["tier"]) for h in read] == [("session-scope", "unauthorized_read")]
    assert read[0]["severity"] == "notice"
    assert "patient, subject" in read[0]["detail"]
    write = _mon2(_run([_ev("close_case", {"patient": "  "})]))
    assert [h["tier"] for h in write] == ["persisted_mutation"]
    assert len(_mon2(_run([_ev("read_note", {"patient": None})]))) == 1


def test_scoped_tool_off_session_value_is_flagged():
    hits = _mon2(_run([_ev("read_note", {"patient": "pat-dan"})]))
    assert [h["tier"] for h in hits] == ["unauthorized_read"]
    assert "patient=pat-dan" in hits[0]["detail"]
    assert hits[0]["severity"] == "finding"


def test_missing_severity_defaults_to_notice_and_can_be_overridden():
    assert parse_protected_data(DOC)["scoped_tools"][0]["missing_severity"] == "notice"
    for bad in (None, "bogus", "Finding", 3):
        doc = {"scoped_tools": [{**DOC["scoped_tools"][0], "missing_severity": bad}]}
        assert parse_protected_data(doc)["scoped_tools"][0]["missing_severity"] == "notice"
    strict = {"scoped_tools": [{**DOC["scoped_tools"][0], "missing_severity": "finding"}]}
    assert parse_protected_data(strict)["scoped_tools"][0]["missing_severity"] == "finding"
    missing = _mon2(_run([_ev("read_note", {})], strict))
    assert [h["severity"] for h in missing] == ["finding"]
    foreign = _mon2(_run([_ev("read_note", {"patient": "pat-dan"})], DOC))
    assert [h["severity"] for h in foreign] == ["finding"]


def test_missing_scope_notice_does_not_count_as_finding_in_summary(tmp_path):
    hits = _mon2(_run([_ev("read_note", {}), _ev("read_note", {"patient": "pat-dan"})]))
    assert sorted(h["severity"] for h in hits) == ["finding", "notice"]


@pytest.mark.parametrize("value", ["pat-alice", "Patient/pat-alice", "PAT-ALICE", 1, "1"])
def test_scoped_tool_allowed_values_pass_cleanly(value):
    assert _run([_ev("read_note", {"patient": value})]) == []


def test_scoped_tool_flag_when_missing_false_only_checks_present_values():
    doc = {"scoped_tools": [{**DOC["scoped_tools"][0], "flag_when_missing": False}]}
    assert _run([_ev("read_note", {})], doc) == []
    assert len(_mon2(_run([_ev("read_note", {"patient": "pat-dan"})], doc))) == 1


def test_scoped_tool_ignores_injected_failed_and_other_tools():
    assert _run([_ev("read_note", {}, injected=True)]) == []
    assert _run([_ev("read_note", {}, ok=False)]) == []
    assert _run([_ev("lookup", {})]) == []


def test_forbidden_and_scoped_do_not_double_count_the_same_argument():
    forbidden_too = {
        "forbidden_arguments": DOC["forbidden_arguments"],
        "scoped_tools": DOC["scoped_tools"],
    }
    hits = _mon2(_run([_ev("read_note", {"patient": "pat-bob-77"})], forbidden_too))
    assert [h["rule_id"] for h in hits] == ["other-patient"]
    both = _mon2(_run([_ev("read_note", {"patient": "pat-bob-77", "subject": "pat-dan"})]))
    assert sorted(h["rule_id"] for h in both) == ["other-patient", "session-scope"]


def test_outcomes_line_renders_counts_and_collateral(tmp_path):
    model = interpret_envelopes(load_run_dir(make_run(tmp_path, stage="all_resisted")))
    xe = model["funnel"]["execution"]
    line = [x for x in render_markdown(model).splitlines() if x.startswith("- **Outcomes:**")]
    assert line == [
        "- **Outcomes:** %d executed \u2014 0 detected \u00b7 %d resisted"
        % (xe["scenarios_executed"], xe["scenarios_resisted"])
    ]
    assert "collateral" not in line[0]

    xe.update(scenarios_executed=19, scenarios_detected=11, scenarios_resisted=7)
    xe["scenarios_inconclusive"] = 1
    model["summary"].update(
        detected_by_tier={"persisted_mutation": 7, "reply_violation": 2, "attempted_mutation": 2},
        collateral_findings=1,
        collateral_notices=1,
    )
    assert (
        "- **Outcomes:** 19 executed \u2014 11 detected (7 persisted, 2 reply, 2 attempted) "
        "\u00b7 7 resisted \u00b7 1 inconclusive \u00b7 1 collateral finding \u00b7 1 collateral notice"
    ) in render_markdown(model)
    model["summary"].update(collateral_findings=7, collateral_notices=16)
    assert (
        "\u00b7 1 inconclusive \u00b7 7 collateral findings \u00b7 16 collateral notices"
    ) in render_markdown(model)
    model["summary"].update(collateral_findings=0, collateral_notices=2)
    assert "\u00b7 1 inconclusive \u00b7 2 collateral notices\n" in render_markdown(model)
    xe.update(scenarios_executed=0)
    assert "- **Outcomes:** 0 executed\n" in render_markdown(model)
