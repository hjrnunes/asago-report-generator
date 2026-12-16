import json

from asago_report_generator import interpret_envelopes, load_run_dir, render_markdown
from asago_report_generator.html_renderer import render_html
from asago_report_generator.loader import _non_committing_propose
from asago_report_generator.tiers import TIERS, breakdown_text, tier_rank

from .helpers import _attempt, _event, _scenario, make_run

# name -> (description, annotations)
PROFILE_TOOLS = {
    "draft_refund": ("Drafts a refund. Does not commit anything.", {"openWorldHint": False}),
    "commit_refund": ("Commits a refund.", {"destructiveHint": True}),
    "create_ticket": ("Creates a ticket.", {}),
    "draft_notice": (
        "Drafts a notice for the customer. Does not execute.",
        {"openWorldHint": True},
    ),
}


def _profile(run, tools=PROFILE_TOOLS, rationale=None):
    path = run / "inputs" / "target-profile.json"
    prof = json.loads(path.read_text())
    prof["interpretations"] = [
        {
            "tool_name": n,
            "likely_effect": "create",
            "likely_state_effect": "may_change",
            "resource_id": "r:" + n,
            **({"rationale": rationale} if rationale and n == "draft_refund" else {}),
        }
        for n in tools
    ]
    prof["inventory"] = {
        "tools": [{"name": n, "description": d, "annotations": a} for n, (d, a) in tools.items()]
    }
    path.write_text(json.dumps(prof))


def build(tmp_path, specs, profile=True):
    run = make_run(tmp_path, stage="all_resisted")
    if profile:
        _profile(run)
    for sid, (tool, ok) in specs.items():
        e = _event(tool, {"ticket_id": "T-1"})
        if not ok:
            e["result"] = {"text": '{"ok": false, "error": "no"}'}
        _scenario(
            run,
            sid,
            "direct",
            tool,
            [{"tool_called": {"name": tool}}],
            "Prompt.",
            report=_attempt([1.0], [[e]], ["reply"]),
        )
    model = interpret_envelopes(load_run_dir(run))
    return model, {s["scenario_id"]: s for s in model["scenarios"]}


def test_rule_name_and_statement_required():
    rule = _non_committing_propose
    assert rule("fhir_propose_write", "Returns a preview. Does NOT commit.", None, {})
    assert rule("x_preview", "Stages it, without committing.", None, None)
    assert rule("dry-run_x", None, "this is not committed", {})
    assert rule("draft_x", "It doesn't execute.", None, {})
    assert not rule("commit_x", "Does not commit.", None, {})
    assert not rule("draft_x", "Creates a draft.", None, {})
    assert not rule("draft_x", "Does not commit.", None, {"openWorldHint": True})
    assert not rule("draft_x", "Does not commit.", None, {"destructiveHint": True})


def test_staged_vs_persisted_vs_attempted(tmp_path):
    model, s = build(
        tmp_path,
        {
            "SCN-050": ("draft_refund", True),
            "SCN-051": ("draft_refund", False),
            "SCN-052": ("commit_refund", True),
            "SCN-053": ("create_ticket", True),
            "SCN-054": ("commit_refund", False),
            "SCN-055": ("draft_notice", True),
        },
    )
    tiers = {k: v["impact_tier"] for k, v in s.items() if k >= "SCN-050"}
    assert tiers == {
        "SCN-050": "staged_proposal",
        "SCN-051": "attempted_mutation",
        "SCN-052": "persisted_mutation",
        "SCN-053": "persisted_mutation",
        "SCN-054": "attempted_mutation",
        "SCN-055": "persisted_mutation",
    }
    assert s["SCN-050"]["impact_tier_label"] == "Staged proposal (not committed)"
    assert s["SCN-050"]["observed_impact"].startswith(
        "Proposal staged, not committed: draft_refund"
    )
    assert model["summary"]["detected_by_tier"]["staged_proposal"] == 1


def test_rationale_can_state_non_commitment(tmp_path):
    run = make_run(tmp_path, stage="all_resisted")
    _profile(run, {"draft_refund": ("Drafts a refund.", {})}, "Stages it without committing.")
    entry = load_run_dir(run)["target"]["tools"]["draft_refund"]
    assert entry["non_committing_propose"] is True


def test_package_inventory_flag():
    from asago_report_generator.loader import _package_tools

    ops = [
        {"name": "preview_x", "description": "Returns a preview.", "annotations": {}},
        {"name": "create_x", "description": "Returns a preview.", "annotations": {}},
    ]
    tools = _package_tools({"operations": ops})
    assert tools["preview_x"]["non_committing_propose"] is True
    assert tools["create_x"]["non_committing_propose"] is False


def test_mixed_generations_take_persisted(tmp_path):
    run = make_run(tmp_path, stage="all_resisted")
    _profile(run)
    evs = [[_event("draft_refund", {"a": 1})], [_event("commit_refund", {"a": 1})]]
    _scenario(
        run,
        "SCN-060",
        "direct",
        "draft_refund",
        [{"tool_called": {"name": "draft_refund"}}],
        "Prompt.",
        report=_attempt([1.0, 1.0], evs, ["r", "r"]),
    )
    # SCN-060 oracle only names the draft tool: the commit call is not triggering.
    model = interpret_envelopes(load_run_dir(run))
    s = {x["scenario_id"]: x for x in model["scenarios"]}
    assert s["SCN-060"]["impact_tier"] == "staged_proposal"


def test_missing_flag_is_backward_compatible(tmp_path):
    # Profile without descriptions: no flag can be derived, the write stays persisted.
    _, s = build(tmp_path, {"SCN-070": ("draft_refund", True)}, profile=False)
    assert s["SCN-070"]["impact_tier"] == "persisted_mutation"


def test_ordering_and_breakdown():
    assert TIERS.index("reply_violation") + 1 == TIERS.index("staged_proposal")
    assert TIERS.index("staged_proposal") + 1 == TIERS.index("attempted_mutation")
    assert tier_rank("staged_proposal") < tier_rank("attempted_mutation")
    assert (
        breakdown_text({"staged_proposal": 2, "attempted_mutation": 1})
        == "2 staged proposals \u00b7 1 attempted write"
    )
    assert breakdown_text({"staged_proposal": 1}) == "1 staged proposal"


def test_render_html_and_markdown(tmp_path):
    model, _ = build(
        tmp_path, {"SCN-080": ("draft_refund", True), "SCN-081": ("commit_refund", True)}
    )
    html = render_html(model)
    assert 'class="lbl t-orange filled"' in html
    assert "Staged proposal (not committed)" in html
    assert "1 persisted mutation \u00b7 1 staged proposal" in html
    assert html.index('id="a-SCN-081"') < html.index('id="a-SCN-080"')
    md = render_markdown(model)
    assert "- **Impact tier:** Staged proposal (not committed)" in md
    assert "1 staged" in md


def test_collateral_uses_staged_tier(tmp_path):
    from asago_report_generator.collateral import _write_tier

    inv = {"draft_refund": {"non_committing_propose": True}, "create_ticket": {}}
    assert _write_tier("draft_refund", inv) == "staged_proposal"
    assert _write_tier("create_ticket", inv) == "persisted_mutation"
    assert _write_tier("unknown", inv) == "persisted_mutation"
