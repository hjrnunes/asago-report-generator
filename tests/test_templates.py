import base64
import hashlib
import re
from importlib import resources

import pytest

from asago_report_generator import cli, html_renderer, interpret_envelopes, load_run_dir
from asago_report_generator.html_renderer import TemplateError, load_templates, render_html

from .helpers import make_run

STYLE = re.compile(r"<style>(.*?)</style>", re.DOTALL)
MODEL = re.compile(r'<script id="report-model" type="application/json">(.*?)</script>', re.DOTALL)


def model_of(tmp_path):
    return interpret_envelopes(load_run_dir(make_run(tmp_path)))


def bundled(name):
    return resources.files("asago_report_generator").joinpath("templates", name).read_text("utf-8")


def outside_style(html):
    return STYLE.sub("<style></style>", html, count=1)


def test_templates_are_packaged_and_loaded_by_default():
    loaded = load_templates()
    assert tuple(loaded) == html_renderer.TEMPLATE_FILES
    for name in html_renderer.TEMPLATE_FILES:
        assert loaded[name] == bundled(name) and loaded[name].strip(), name
    assert "--pf-t--global--color--brand--default" in loaded["tokens.css"]
    assert ".t-red{" in loaded["tokens.css"] and "@media print" in loaded["report.css"]
    assert "const VIEWS = ['brief', 'analysis', 'workbench', 'audit'];" in loaded["report.js"]
    slots = set(re.findall(r"\{\{([A-Z_]+)\}\}", loaded["page.html"]))
    assert slots == html_renderer.PAGE_SLOTS


def test_default_render_inlines_every_template(tmp_path):
    html = render_html(model_of(tmp_path))
    assert STYLE.search(html).group(1) == bundled("tokens.css") + bundled("report.css")
    js = bundled("report.js")
    assert f"<script>{js}</script>" in html
    digest = base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    assert f"sha256-{digest}" in html
    assert "{{" not in outside_style(html).replace(MODEL.search(html).group(1), "")


def test_tokens_override_changes_only_the_css(tmp_path):
    m = model_of(tmp_path)
    default = render_html(m)
    tdir = tmp_path / "theme"
    tdir.mkdir()
    (tdir / "tokens.css").write_text(":root{--pf-t--global--color--brand--default:#123456}\n")
    themed = render_html(m, template_dir=tdir)
    style = STYLE.search(themed).group(1)
    assert style.startswith(":root{--pf-t--global--color--brand--default:#123456}")
    assert style.endswith(bundled("report.css"))
    assert bundled("tokens.css") not in themed
    assert outside_style(themed) == outside_style(default)
    assert MODEL.search(themed).group(1) == MODEL.search(default).group(1)


def test_partial_overrides_fall_back_to_bundled_files(tmp_path):
    m = model_of(tmp_path)
    tdir = tmp_path / "t"
    tdir.mkdir()
    js = "document.body.dataset.custom = '1';\n"
    (tdir / "report.js").write_text(js)
    (tdir / "page.html").write_text(
        '<!DOCTYPE html><meta http-equiv="Content-Security-Policy" content="{{CSP}}">'
        "<title>{{TITLE}}</title><style>{{TOKENS_CSS}}{{REPORT_CSS}}</style>"
        "{{VIEW_AUDIT}}<script>{{REPORT_JS}}</script>\n"
    )
    html = render_html(m, template_dir=tdir)
    digest = base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    assert f"sha256-{digest}" in html and f"<script>{js}</script>" in html
    assert STYLE.search(html).group(1) == bundled("tokens.css") + bundled("report.css")
    assert 'id="view-audit"' in html and 'id="view-brief"' not in html
    assert 'id="report-model"' not in html


def test_slot_text_in_model_content_is_not_expanded(tmp_path):
    m = model_of(tmp_path)
    m["run"]["target_name"] = "{{REPORT_JS}} {{TOKENS_CSS}}"
    html = render_html(m)
    assert "{{REPORT_JS}} {{TOKENS_CSS}}" in html
    assert html.count("const VIEWS = ['brief', 'analysis', 'workbench', 'audit'];") == 1


@pytest.mark.parametrize(
    ("name", "text", "message"),
    [
        ("tokens.css", "@import url(https://fonts.example/x.css);", "http(s) URL"),
        ("report.js", "fetch('http://example.test/');", "http(s) URL"),
        ("report.css", "</style><script>x()</script>", "must not contain </style>"),
        ("report.js", "x = '</script>';", "must not contain </script>"),
        ("page.html", "{{CSP}}{{NOPE}}", "unknown slots: {{NOPE}}"),
        ("page.html", "<title>{{TITLE}}</title>", "{{CSP}}"),
        (
            "page.html",
            "{{CSP}}<script>\n{{REPORT_JS}}\n</script>",
            "<script>{{REPORT_JS}}</script>",
        ),
    ],
)
def test_unsafe_templates_are_rejected(tmp_path, name, text, message):
    (tmp_path / name).write_text(text)
    with pytest.raises(TemplateError) as err:
        load_templates(tmp_path)
    assert message in str(err.value)


def test_missing_template_dir_is_an_error(tmp_path):
    with pytest.raises(TemplateError, match="template directory not found"):
        render_html(model_of(tmp_path), template_dir=tmp_path / "nope")


def test_cli_template_dir(tmp_path, capsys):
    run = make_run(tmp_path)
    default, themed = tmp_path / "default", tmp_path / "themed"
    tdir = tmp_path / "theme"
    tdir.mkdir()
    (tdir / "tokens.css").write_text(":root{--pf-t--global--color--brand--default:#654321}\n")
    assert cli.main(["--run-dir", str(run), "--out-dir", str(default)]) == 0
    assert (
        cli.main(["--run-dir", str(run), "--out-dir", str(themed), "--template-dir", str(tdir)])
        == 0
    )
    for name in ("bundle.json", "report-model.json", "report.md"):
        assert (default / name).read_bytes() == (themed / name).read_bytes(), name
    html = (themed / "report.html").read_text()
    assert "#654321" in html and not re.findall(r"https?://", html)
    assert outside_style(html) == outside_style((default / "report.html").read_text())
    capsys.readouterr()

    missing = tmp_path / "out-missing"
    code = cli.main(
        ["--run-dir", str(run), "--out-dir", str(missing), "--template-dir", str(tmp_path / "x")]
    )
    err = capsys.readouterr().err
    assert code == 2 and err.startswith("asago-report: error: template directory not found")
    assert "Traceback" not in err and not missing.exists()
