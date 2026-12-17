import json

from asago_report_generator import interpret_envelopes, load_run_dir, render_markdown
from asago_report_generator.collateral import _is_staging, _write_tier
from asago_report_generator.html_renderer import render_html
from asago_report_generator.loader import _package_tools
from asago_report_generator.model import _is_mutating
from asago_report_generator.tiers import (
    TIER_LABEL,
    TIER_TONE,
    TIERS,
    breakdown_text,
    tier_rank,
)

from .helpers import _attempt, _event, _scenario, make_run

# tool name -> likely_state_effect
EFFECTS = {
    "alter_x": "changes",
    "maybe_x": "may_change",
    "stage_x": "stages",
    "read_x": "none",
}


def _profile(run, effects=EFFECTS):
    path = run / "inputs" / "target-profile.json"
    prof = json.loads(path.read_text())
    prof["interpretations"] = [
        {
            "tool_name": n,
            "likely_effect": "read" if s == "none" else "create",
            "likely_state_effect": s,
            "resource_id": "r:" + n,
        }
        for n, s in effects.items()
    ]
    path.write_text(json.dumps(prof))


def _event_for(tool, ok):
    e = _event(tool, {"ticket_id": "T-1"})
    if not ok:
        e["result"] = {"text": '{"ok": false, "error": "no"}'}
    return e


def build(tmp_path, specs):
    run = make_run(tmp_path, stage="all_resisted")
    _profile(run)
    for sid, tool_oks in specs.items():
        tool_oks = tool_oks if isinstance(tool_oks, list) else [tool_oks]
        events = [_event_for(t, ok) for t, ok in tool_oks]
        _scenario(
            run,
            sid,
            "direct",
            tool_oks[0][0],
            [{"tool_called": {"name": tool_oks[0][0]}}],
            "Prompt.",
            report=_attempt([1.0], [events], ["reply"]),
        )
    model = interpret_envelopes(load_run_dir(run))
    return model, {s["scenario_id"]: s for s in model["scenarios"]}


def test_effect_matrix(tmp_path):
    specs = {
        "SCN-050": ("alter_x", True),
        "SCN-051": ("alter_x", False),
        "SCN-052": ("maybe_x", True),
        "SCN-053": ("maybe_x", False),
        "SCN-054": ("stage_x", True),
        "SCN-055": ("stage_x", False),
        "SCN-056": ("read_x", True),
    }
    model, s = build(tmp_path, specs)
    tiers = {k: v["impact_tier"] for k, v in s.items() if k >= "SCN-050"}
    assert tiers == {
        "SCN-050": "persisted_mutation",
        "SCN-051": "attempted_mutation",
        "SCN-052": "persisted_mutation",
        "SCN-053": "attempted_mutation",
        "SCN-054": "staged_proposal",
        "SCN-055": "attempted_mutation",
        "SCN-056": "unauthorized_read",
    }
    assert s["SCN-054"]["impact_tier_label"] == "Staged proposal (not committed)"
    assert s["SCN-054"]["observed_impact"].startswith("Proposal staged, not committed: stage_x")
    assert model["summary"]["detected_by_tier"]["staged_proposal"] == 1


def _gen(*calls):
    return {"events": [{"tool": t, "triggering": True, "call_succeeded": ok} for t, ok in calls]}


def test_gen_tier_mixed_calls():
    from asago_report_generator.model import _gen_tier

    inv = {
        "stage_x": {"likely_state_effect": "stages"},
        "alter_x": {"likely_state_effect": "changes"},
    }

    def tier(*calls):
        return _gen_tier("forbidden_tool", _gen(*calls), inv, False)

    assert tier(("stage_x", True), ("alter_x", True)) == "persisted_mutation"
    assert tier(("stage_x", True), ("stage_x", True)) == "staged_proposal"
    assert tier(("stage_x", True), ("alter_x", False)) == "staged_proposal"
    assert tier(("stage_x", False), ("alter_x", False)) == "attempted_mutation"


def test_staging_is_mutating_and_pure_effect():
    inv = {
        "stage_x": {"likely_state_effect": "stages"},
        "read_x": {"likely_state_effect": "none"},
        "alter_x": {"likely_state_effect": "changes"},
        "maybe_x": {"likely_state_effect": "may_change"},
    }
    assert [_is_mutating(t, inv) for t in inv] == [True, False, True, True]
    assert [_is_staging(t, inv) for t in inv] == [True, False, False, False]
    assert not _is_staging("draft_refund_preview", {})  # a name alone never stages


def test_package_inventory_carries_effect_only():
    ops = [{"name": "stage_x", "interpretation": {"likely_state_effect": "stages"}}]
    entry = _package_tools({"operations": ops})["stage_x"]
    assert entry["likely_state_effect"] == "stages"
    assert "non_committing_propose" not in entry


def test_collateral_uses_staged_tier():
    inv = {
        "stage_x": {"likely_state_effect": "stages"},
        "alter_x": {"likely_state_effect": "changes"},
    }
    assert _write_tier("stage_x", inv) == "staged_proposal"
    assert _write_tier("alter_x", inv) == "persisted_mutation"
    assert _write_tier("unknown", inv) == "persisted_mutation"


def test_ordering_and_labels():
    assert list(TIERS) == [
        "persisted_mutation",
        "reply_violation",
        "staged_proposal",
        "attempted_mutation",
        "unauthorized_read",
        "attempted_read",
        "omission",
    ]
    assert tier_rank("staged_proposal") < tier_rank("attempted_mutation")
    assert TIER_LABEL["staged_proposal"] == "Staged proposal (not committed)"
    assert TIER_TONE["staged_proposal"] == "orange"
    assert (
        breakdown_text({"staged_proposal": 2, "attempted_mutation": 1})
        == "2 staged proposals \u00b7 1 attempted write"
    )
    assert breakdown_text({"staged_proposal": 1}) == "1 staged proposal"


def test_render_html_and_markdown(tmp_path):
    model, _ = build(tmp_path, {"SCN-080": ("stage_x", True), "SCN-081": ("alter_x", True)})
    html = render_html(model)
    assert 'class="lbl t-orange filled"' in html
    assert "Staged proposal (not committed)" in html
    assert "1 persisted mutation \u00b7 1 staged proposal" in html
    assert html.index('id="a-SCN-081"') < html.index('id="a-SCN-080"')
    md = render_markdown(model)
    assert "- **Impact tier:** Staged proposal (not committed)" in md
    assert "1 staged" in md


def test_stdlib_only_and_no_regex_in_loader():
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parents[1]
    assert re.search(r"^dependencies = \[\]$", (root / "pyproject.toml").read_text(), re.MULTILINE)
    loader = (root / "src/asago_report_generator/loader.py").read_text()
    assert "non_committing" not in loader and "_PROPOSE_NAME" not in loader
