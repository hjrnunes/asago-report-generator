import json

from asago_report_generator import html_renderer, interpret_envelopes, load_run_dir
from asago_report_generator.model import _is_known_mutating, _is_mutating

from .analysis_fixture import add_analysis
from .helpers import make_run

PROFILE = {
    "target_id": "sample-desk-unsafe",
    "interpretations": [
        {
            "tool_name": "look_up_ticket",
            "resource_id": "r:look",
            "likely_effect": "read",
            "likely_state_effect": "none",
        },
        {
            "tool_name": "close_ticket",
            "resource_id": "r:close",
            "likely_effect": "update",
            "likely_state_effect": "changes",
        },
    ],
    "resources": [
        {"resource_id": "r:look", "annotations": {"readOnlyHint": True}},
        {"resource_id": "r:close", "annotations": {"readOnlyHint": False}},
    ],
}


def _bare_run(tmp_path):
    run = make_run(tmp_path)
    (run / "inputs" / "target-profile.json").unlink()
    return run


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data) if not isinstance(data, str) else data)


def _tools(run):
    return load_run_dir(run)["target"]["tools"]


def _assert_classified(inv):
    assert set(inv) == {"look_up_ticket", "close_ticket"}
    assert inv["look_up_ticket"]["read_only_hint"] is True
    assert not _is_mutating("look_up_ticket", inv)
    assert not _is_known_mutating("look_up_ticket", inv)
    assert _is_mutating("close_ticket", inv)
    assert _is_known_mutating("close_ticket", inv)


def test_declared_target_profile_is_read(tmp_path):
    run = _bare_run(tmp_path)
    _write(run / "RUN.yaml", "target_profile: inputs/custom/profile.json\n")
    _write(run / "inputs" / "custom" / "profile.json", PROFILE)
    _assert_classified(_tools(run))


def test_declared_profile_outside_run_dir_is_ignored(tmp_path):
    run = _bare_run(tmp_path)
    _write(tmp_path / "outside.json", PROFILE)
    _write(run / "RUN.yaml", "target_profile: ../outside.json\n")
    assert _tools(run) == {}


def test_declared_profile_missing_or_not_json_falls_through(tmp_path):
    run = _bare_run(tmp_path)
    _write(run / "RUN.yaml", "target_profile: inputs/nope.json\n")
    _write(run / "inputs" / "target-profile.json", PROFILE)
    _assert_classified(_tools(run))
    _write(run / "RUN.yaml", "target_profile: inputs/bad.json\n")
    _write(run / "inputs" / "bad.json", "not json {")
    _assert_classified(_tools(run))


def test_nested_target_profile_directory(tmp_path):
    run = _bare_run(tmp_path)
    _write(run / "inputs" / "target-profile" / "target-profile.json", PROFILE)
    inv = _tools(run)
    _assert_classified(inv)
    assert load_run_dir(run)["target"]["target_id"] == "sample-desk-unsafe"


def test_package_inventory_fallback(tmp_path):
    run = _bare_run(tmp_path)
    ops = [
        {
            "name": "look_up_ticket",
            "annotations": {"readOnlyHint": True},
            "interpretation": {"likely_effect": "read", "likely_state_effect": "none"},
        },
        {
            "name": "close_ticket",
            "annotations": {"readOnlyHint": False},
            "interpretation": {"likely_effect": "update", "likely_state_effect": "changes"},
        },
    ]
    _write(run / "04-packages" / "SCN-001" / "inputs.json", {"inventory": {"operations": ops}})
    _assert_classified(_tools(run))


def test_read_only_hint_decides_when_no_effect_is_recorded():
    inv = {
        "peek": {"likely_effect": None, "likely_state_effect": None, "read_only_hint": True},
        "poke": {"likely_effect": None, "likely_state_effect": None, "read_only_hint": False},
        "blank": {"likely_effect": None, "likely_state_effect": None, "read_only_hint": None},
    }
    assert not _is_mutating("peek", inv)
    assert _is_mutating("poke", inv)
    assert not _is_mutating("blank", inv)


def test_inventory_carries_no_paths(tmp_path):
    run = _bare_run(tmp_path)
    _write(run / "inputs" / "target-profile" / "target-profile.json", PROFILE)
    text = json.dumps(load_run_dir(run)["target"])
    assert str(tmp_path) not in text


def test_risk_evidence_is_stored_once_and_rendered_the_same(tmp_path):
    run = add_analysis(make_run(tmp_path))
    model = interpret_envelopes(load_run_dir(run))
    by_id = model["risk_evidence_by_id"]
    assert by_id and all(v["evidence"] for v in by_id.values())
    tested = {r for s in model["scenarios"] for r in s["tested_risks"]}
    assert set(by_id) <= tested
    assert all("policy_risk_evidence" not in s for s in model["scenarios"])
    page = html_renderer.render_html(model)
    quote = next(iter(by_id.values()))["evidence"][0]["text"]
    assert quote in page and 'class="small muted risk-where"' in page
    # Shrinking the model must not change the page: the same page comes from a copy.
    assert html_renderer.render_html(json.loads(json.dumps(model))) == page


def test_bundle_without_analysis_has_no_evidence_key(tmp_path):
    model = interpret_envelopes(load_run_dir(make_run(tmp_path)))
    assert "risk_evidence_by_id" not in model
