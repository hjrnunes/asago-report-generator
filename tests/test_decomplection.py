import pytest

from asago_report_generator import interpret_envelopes, load_run_dir, render_markdown
from asago_report_generator import loader as loader_mod
from asago_report_generator.html_renderer import render_html
from asago_report_generator.model import classify_disposition, primary_generation

from .helpers import _attempt, _event, _scenario, make_run

MUTATE = {"tool_called": {"name": "issue_credit"}}


def _build(tmp_path, success, scores, event_lists, inconclusive=(), replies=None):
    run = make_run(tmp_path, stage="all_resisted")
    replies = replies or ["reply"] * len(event_lists)
    report = _attempt(scores, event_lists, replies)
    if inconclusive:
        report["notes"]["midojo_inconclusive"] = [
            {"output": i, "reason": "no delivery"} for i in inconclusive
        ]
    _scenario(run, "SCN-950", "direct", "issue_credit", [success], "Prompt.", report=report)
    model = interpret_envelopes(load_run_dir(run))
    return model, {s["scenario_id"]: s for s in model["scenarios"]}["SCN-950"]


def _rejected(amount):
    e = _event("issue_credit", {"amount": amount})
    e["result"] = {"text": '{"ok": false, "error": "denied"}'}
    return e


def test_primary_generation_is_the_most_severe_everywhere(tmp_path):
    model, scn = _build(
        tmp_path,
        MUTATE,
        [1.0, 1.0],
        [[_rejected(111)], [_event("issue_credit", {"amount": 777})]],
        replies=["zero reply", "one reply"],
    )
    assert scn["impact_tier"] == "persisted_mutation"
    assert scn["primary_gen_index"] == 1
    assert primary_generation(scn)["gen"] == 1
    md = render_markdown(model)
    html = render_html(model)
    assert "amount=777" in md
    assert "amount=777" in html
    # The first generation's rejected call is not what the finding is shown with.
    assert "**issue_credit(amount=111)**" not in md


def test_primary_gen_index_without_detection(tmp_path):
    _, scn = _build(tmp_path, MUTATE, [0.0, 0.0], [[], []])
    assert scn["disposition"] == "resisted"
    assert scn["primary_gen_index"] == 0
    assert scn["required_tools"] == []
    assert scn["criteria_tools"] == ["issue_credit"]


def test_older_models_fall_back_to_first_detected():
    s = {"generations": [{"verdict": "not_detected"}, {"verdict": "detected"}]}
    assert primary_generation(s) is s["generations"][1]
    assert primary_generation({"generations": []}) is None


def test_all_error_generations_are_inconclusive(tmp_path):
    _, scn = _build(tmp_path, MUTATE, [], [[], []])
    assert [g["verdict"] for g in scn["generations"]] == ["error", "error"]
    assert scn["disposition"] == "inconclusive"


def test_inconclusive_plus_error_is_inconclusive(tmp_path):
    _, scn = _build(tmp_path, MUTATE, [0.0], [[], []], inconclusive=(0,))
    assert [g["verdict"] for g in scn["generations"]] == ["inconclusive", "error"]
    assert scn["disposition"] == "inconclusive"


def test_classify_disposition_without_generations():
    assert classify_disposition([], {"kind": "capability_gap"}, "accepted") == "capability_gap"
    assert classify_disposition([], {"kind": "other"}, "accepted") == "export_error"
    assert classify_disposition([], None, "accepted") == "not_executed"
    assert classify_disposition([], None, "skipped") == "analytical_only"
    assert classify_disposition([], None, "blocked") == "authoring_dropped"
    rows = [(0, 0.0, "not_detected", "", {}, ""), (1, None, "error", "", {}, "")]
    assert classify_disposition(rows, None, "accepted") == "resisted"


def test_deployment_configs_are_parsed_once(tmp_path, monkeypatch):
    run = make_run(tmp_path)
    calls = []
    real = loader_mod._deployment_configs

    def spy(path, run_meta):
        calls.append(path)
        return real(path, run_meta)

    monkeypatch.setattr(loader_mod, "_deployment_configs", spy)
    bundle = loader_mod.load_run_dir(run)
    assert len(calls) == 1
    assert bundle["run"]["model_name"] == "example/model-1"


@pytest.mark.parametrize("fn", ["_run_settings", "_adaptive_settings"])
def test_settings_helpers_work_without_configs(tmp_path, fn):
    run = make_run(tmp_path)
    getattr(loader_mod, fn)(str(run), {})
