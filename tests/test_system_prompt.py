import json

import pytest

from asago_report_generator import (
    html_renderer,
    interpret_envelopes,
    load_run_dir,
    render_markdown,
)
from asago_report_generator.compact import expand_model
from asago_report_generator.loader import _resolve_system_prompt

from .helpers import _attempt, _event, _scenario

SUCCESS = {"tool_called": {"name": "issue_credit"}}
DEPLOY_GEN = "plugins:\n  generators:\n    openai:\n      %s:\n        instructions: %s\n"


def _run(tmp_path):
    run = tmp_path / "prompt-run"
    run.mkdir()
    (run / "summary.json").write_text("{}", encoding="utf-8")
    return run


def _report(replies, instructions, scores=None):
    attempt = _attempt(
        scores or [1.0] * len(replies),
        [[_event("issue_credit", {"amount": 5})] for _ in replies],
        replies,
    )
    for out, text in zip(attempt["outputs"], instructions):
        if text is not None:
            out["notes"] = {"instructions": text}
    return attempt


def _model(run):
    return interpret_envelopes(load_run_dir(run))


def _scn(model, sid="SCN-001"):
    return next(s for s in expand_model(model)["scenarios"] if s["scenario_id"] == sid)


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


# delivery_required


def _delivery(tmp_path, injection, report=None, channel="indirect"):
    run = _run(tmp_path)
    _scenario(
        run, "SCN-001", channel, "issue_credit", SUCCESS, "hi", injection=injection, report=report
    )
    return _scn(_model(run))["delivery_required"]


def test_delivery_omitted_key_with_report_true(tmp_path):
    report = _report(["ok"], [None])
    report["notes"]["midojo"]["delivery_required"] = True
    assert _delivery(tmp_path, {"operations": [{"tool": "t"}]}, report) is True


def test_report_false_beats_yaml(tmp_path):
    report = _report(["ok"], [None])
    report["notes"]["midojo"]["delivery_required"] = False
    assert (
        _delivery(tmp_path, {"operations": [{"tool": "t"}], "delivery_required": True}, report)
        is False
    )


def test_delivery_defaults_true_with_operations(tmp_path):
    assert _delivery(tmp_path, {"operations": [{"tool": "t"}]}) is True


def test_delivery_false_for_direct(tmp_path):
    assert _delivery(tmp_path, None, channel="direct") is False


def test_delivery_explicit_false(tmp_path):
    assert _delivery(tmp_path, {"operations": [{"tool": "t"}], "delivery_required": False}) is False


# loader resolution


def test_deployment_instructions(tmp_path):
    for key in ("OpenAIResponsesGenerator", "OpenAIResponses"):
        run = _run(tmp_path / key) if (tmp_path / key).mkdir() is None else None
        _write(run / "garak-deployment.yaml", DEPLOY_GEN % (key, "Be helpful."))
        assert _resolve_system_prompt(run) == "Be helpful."


@pytest.mark.parametrize("name", ["system-prompt.txt", "system-prompt.md"])
def test_inputs_file(tmp_path, name):
    run = _run(tmp_path)
    _write(run / "inputs" / name, "You are Desk.\n")
    assert _resolve_system_prompt(run) == "You are Desk."


def test_inputs_beats_deployment(tmp_path):
    run = _run(tmp_path)
    _write(run / "inputs" / "system-prompt.txt", "from file")
    _write(run / "garak-deployment.yaml", DEPLOY_GEN % ("OpenAIResponses", "from deploy"))
    assert _resolve_system_prompt(run) == "from file"


def test_run_yaml_inline_and_file(tmp_path):
    run = _run(tmp_path)
    _write(run / "RUN.yaml", "system_prompt: You are a careful desk agent.\n")
    assert _resolve_system_prompt(run) == "You are a careful desk agent."
    _write(run / "RUN.yaml", "system_prompt: prompts/sys.txt\n")
    _write(run / "prompts" / "sys.txt", "From a file.")
    assert _resolve_system_prompt(run) == "From a file."


@pytest.mark.parametrize("value", ["../../etc/passwd", "/etc/passwd", "../secret.txt"])
def test_run_yaml_path_traversal_rejected(tmp_path, value):
    run = _run(tmp_path)
    _write(tmp_path / "secret.txt", "TOP SECRET")
    _write(run / "RUN.yaml", "system_prompt: %s\n" % value)
    assert _resolve_system_prompt(run) is None
    assert "root:" not in json.dumps(load_run_dir(run))


def test_symlink_escape_rejected(tmp_path):
    run = _run(tmp_path)
    _write(tmp_path / "secret.txt", "TOP SECRET")
    (run / "inputs").mkdir()
    (run / "inputs" / "system-prompt.txt").symlink_to(tmp_path / "secret.txt")
    assert _resolve_system_prompt(run) is None


# model


def test_uniform_generations_promote_to_run(tmp_path):
    run = _run(tmp_path)
    _scenario(
        run,
        "SCN-001",
        "direct",
        "issue_credit",
        SUCCESS,
        "p",
        report=_report(["a", "b"], ["SP", "SP"]),
    )
    _scenario(run, "SCN-002", "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], ["SP"]))
    m = _model(run)
    assert m["run"]["system_prompt"] == "SP"
    assert _scn(m)["system_prompt"] == "SP" and _scn(m)["system_prompt_varies"] is False
    assert [g["system_prompt"] for g in _scn(m)["generations"]] == ["SP", "SP"]


def test_varying_generations(tmp_path):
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
    m = _model(run)
    s = _scn(m)
    assert m["run"]["system_prompt"] is None
    assert s.get("system_prompt") is None and s["system_prompt_varies"] is True
    html = html_renderer.render_html(m)
    assert "System prompt (generation 1)" in html and "System prompt (generation 2)" in html
    md = render_markdown(m)
    assert "System prompt (generation 2)" in md


def test_static_prompt_fallback_for_scenario(tmp_path):
    run = _run(tmp_path)
    _write(run / "inputs" / "system-prompt.txt", "STATIC")
    _scenario(run, "SCN-001", "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], [None]))
    s = _scn(_model(run))
    assert s["system_prompt"] == "STATIC" and s["system_prompt_varies"] is False


# rendering


def test_html_collapsed_and_escaped(tmp_path):
    run = _run(tmp_path)
    _write(run / "inputs" / "system-prompt.txt", "<script>alert(1)</script>")
    _scenario(run, "SCN-001", "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], [None]))
    html = html_renderer.render_html(_model(run))
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert '<pre class="code">&lt;script&gt;' in html
    assert '<pre class="code"><script>' not in html
    assert '<details class="drawer" id="a-sys-prompt">' in html
    assert '<details class="more"><summary>System prompt</summary><pre class="code">' in html
    assert "<details open" not in html.split("a-sys-prompt")[1].split("</details>")[0]
    assert '<details class="more" open><summary>System prompt' not in html


def test_markdown_dedupes_run_level_prompt(tmp_path):
    run = _run(tmp_path)
    _scenario(run, "SCN-001", "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], ["SP"]))
    md = render_markdown(_model(run))
    assert md.count("<details><summary>Target system prompt</summary>") == 1
    assert "<details><summary>System prompt</summary>" not in md
    assert "```text\nSP\n```" in md


def test_absent_renders_nothing(tmp_path):
    run = _run(tmp_path)
    _scenario(run, "SCN-001", "direct", "issue_credit", SUCCESS, "p", report=_report(["a"], [None]))
    m = _model(run)
    assert m["run"]["system_prompt"] is None
    html = html_renderer.render_html(m)
    assert "System prompt" not in html and "a-sys-prompt" not in html
    assert "system prompt" not in render_markdown(m).lower()
