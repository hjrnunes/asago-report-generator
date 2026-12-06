import re

from asago_report_generator import html_renderer, interpret_envelopes, load_run_dir, render_markdown

from .analysis_fixture import LEAK_MARKERS, add_analysis
from .helpers import make_run

GATE = "The STPA analysis gate refused this run"


def analysed(tmp_path, **kw):
    return interpret_envelopes(load_run_dir(add_analysis(make_run(tmp_path), **kw)))


def refused(tmp_path):
    run = tmp_path / "analysis-only"
    run.mkdir(parents=True)
    add_analysis(run, refused=True, risks=False)
    return interpret_envelopes(load_run_dir(run))


def view(html, key):
    start = html.index(f'id="view-{key}"')
    end = html.find('<section class="view"', start)
    return html[start : end if end > 0 else len(html)]


def rows(html, table):
    body = re.search(rf'<tbody data-an-rows="{table}">(.*?)</tbody>', html, re.DOTALL)
    return body.group(1).count("<tr data-an-row") if body else 0


def test_four_views_in_switcher_order(tmp_path):
    html = html_renderer.render_html(analysed(tmp_path))
    keys = [k for k, _, _ in html_renderer.VIEWS]
    assert keys == ["brief", "analysis", "workbench", "audit"]
    positions = [html.index(f'data-view-btn="{k}"') for k in keys]
    assert positions == sorted(positions)
    for k in keys:
        assert html.count(f'id="view-{k}"') == 1


def test_analysis_view_shows_every_record_the_model_holds(tmp_path):
    m = analysed(tmp_path)
    a = m["analysis"]
    html = html_renderer.render_html(m)
    an = view(html, "analysis")
    assert rows(an, "ledger") == len(a["risk_ledger"]) == 7
    assert rows(an, "uca") == len(a["ucas"]) == 2
    assert rows(an, "req") == len(a["requirements"]) == 3
    for loss in a["losses"]:
        assert loss["statement"] in an
    assert "Adequacy: adequate" in an and GATE not in an
    assert 'data-goto-item="SCN-001"' in an
    # Untested and outside-boundary risks start hidden behind the "carried" pill.
    hidden = re.findall(r'<tr data-an-row data-k="d=(\w+)"[^>]*hidden>', an)
    assert sorted(hidden) == ["expressed_untested", "outside_boundary"]


def test_brief_workbench_and_audit_gain_analysis_context(tmp_path):
    html = html_renderer.render_html(analysed(tmp_path))
    brief = view(html, "brief")
    labels = re.findall(r'<span class="f-step">\d+</span>([^<]+)', brief)
    assert labels[:2] == ["Policy risks", "STPA analysis"] and len(labels) == 7
    assert 'style="--fn:7"' in brief and 'data-view-link="analysis"' in brief
    assert 'class="lineage"' in view(html, "workbench") and "LS-1" in view(html, "workbench")
    audit = view(html, "audit")
    assert "Mapped policy risks" in audit and "desk-policy.md" in audit


def test_refused_analysis_is_explained_in_every_summary_view(tmp_path):
    m = refused(tmp_path)
    html = html_renderer.render_html(m)
    for key in ("brief", "analysis", "audit"):
        assert GATE in view(html, key), key
    assert "adequacy is no_scenarios" in html and "CCF-1" in html
    md = render_markdown(m)
    assert f"**{GATE}:**" in md and "## System scope and STPA analysis" in md
    assert "| STPA analysis |" in md


def test_legacy_bundle_renders_as_before_with_an_empty_analysis_view(tmp_path):
    m = interpret_envelopes(load_run_dir(make_run(tmp_path)))
    html = html_renderer.render_html(m)
    assert "No map or analyse output in this bundle" in view(html, "analysis")
    brief = view(html, "brief")
    assert "--fn:" not in brief and "Policy risks</div>" not in brief
    assert 'data-view-link="analysis"' not in html and 'class="lineage"' not in html
    md = render_markdown(m)
    assert "System scope and STPA analysis" not in md and "| Policy risks |" not in md


def test_markdown_funnel_starts_with_map_and_analyse(tmp_path):
    md = render_markdown(analysed(tmp_path))
    funnel = md.split("## Pipeline funnel", 1)[1]
    stages = [ln.split("|")[1].strip() for ln in funnel.splitlines() if ln.startswith("| ")][2:4]
    assert stages == ["Policy risks mapped", "STPA analysis"]
    assert "**Losses:**" in md and "A customer receives a credit they are not owed." in md


def test_template_overrides_still_render_the_analysis_view(tmp_path):
    tdir = tmp_path / "theme"
    tdir.mkdir()
    (tdir / "tokens.css").write_text(":root{--x:1}", encoding="utf-8")
    html = html_renderer.render_html(analysed(tmp_path), template_dir=tdir)
    assert ":root{--x:1}" in html and 'data-an-rows="ledger"' in html


def test_rendered_reports_stay_offline_and_leak_nothing(tmp_path):
    for m in (analysed(tmp_path / "a"), refused(tmp_path / "b")):
        out = html_renderer.render_html(m) + render_markdown(m)
        assert not re.findall(r"https?://", out)
        for marker in (*LEAK_MARKERS, "/home/", "llm_calls", "risk_attributions"):
            assert marker not in out, marker
