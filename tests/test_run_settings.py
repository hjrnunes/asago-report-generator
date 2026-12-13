import pytest

from asago_report_generator import load_run_dir

DEPLOY = "plugins:\n  target_name: example/model-1\nrun:\n  generations: 3\n"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(tmp_path):
    run = tmp_path / "custom-run"
    _write(run / "summary.json", "{}")
    return run


def _settings(run):
    meta = load_run_dir(run)["run"]
    return meta["model_name"], meta["generations_per_scenario"]


def test_root_deployment(tmp_path):
    run = _run(tmp_path)
    _write(run / "garak-deployment.yaml", DEPLOY)
    assert _settings(run) == ("example/model-1", 3)


def test_deployment_declared_in_run_yaml(tmp_path):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "garak:\n  deployment: conf/dep.yaml\n")
    _write(run / "conf" / "dep.yaml", DEPLOY)
    assert _settings(run) == ("example/model-1", 3)


def test_deployment_under_inputs(tmp_path):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "target_name: desk\n")
    _write(run / "inputs" / "garak" / "garak-deployment.yaml", DEPLOY)
    assert _settings(run) == ("example/model-1", 3)


@pytest.mark.parametrize("stage", ["06-execute", "06-garak-reports"])
def test_scenario_run_yaml(tmp_path, stage):
    run = _run(tmp_path)
    _write(run / stage / "SCN-001" / "run.yaml", DEPLOY)
    assert _settings(run) == ("example/model-1", 3)


def test_run_yaml_fallbacks(tmp_path):
    run = _run(tmp_path)
    _write(
        run / "RUN.yaml",
        "generations: 4\nmodel_assignments:\n  map: other\n  target: profile-x\n",
    )
    assert _settings(run) == ("profile-x", 4)


def test_explicit_target_model_beats_assignment(tmp_path):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "target_model: explicit/m\nmodel_assignments:\n  target: profile-x\n")
    assert _settings(run)[0] == "explicit/m"


def test_explicit_target_model_beats_deployment_name_but_deployment_sets_generations(tmp_path):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "target_model: explicit/m\ngenerations: 9\n")
    _write(run / "inputs" / "garak" / "garak-deployment.yaml", DEPLOY)
    assert _settings(run) == ("explicit/m", 3)


@pytest.mark.parametrize("declared", ["", "unknown", "None", "n/a", "unused", "null"])
def test_empty_or_placeholder_target_model_falls_back_to_deployment(tmp_path, declared):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "target_model: '%s'\n" % declared)
    _write(run / "inputs" / "garak" / "garak-deployment.yaml", DEPLOY)
    assert _settings(run)[0] == "example/model-1"


def test_omitted_target_model_falls_back_to_deployment(tmp_path):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "generations: 2\n")
    _write(run / "inputs" / "garak" / "garak-deployment.yaml", DEPLOY)
    assert _settings(run)[0] == "example/model-1"


def test_placeholder_target_model_does_not_hide_assignment(tmp_path):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "target_model: unknown\nmodel_assignments:\n  target: profile-x\n")
    assert _settings(run)[0] == "profile-x"


def test_declared_path_cannot_escape_run_dir(tmp_path):
    run = _run(tmp_path)
    _write(tmp_path / "outside.yaml", DEPLOY)
    _write(run / "RUN.yaml", "garak:\n  deployment: ../outside.yaml\n")
    assert _settings(run) == (None, None)


def test_nothing_found(tmp_path):
    assert _settings(_run(tmp_path)) == (None, None)
