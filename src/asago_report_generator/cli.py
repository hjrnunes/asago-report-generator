"""``asago-report``: build the report artefacts from a run directory or a saved bundle."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import html_renderer, markdown_renderer
from .loader import (
    RunInputError,
    load_bundle,
    load_run_dir,
    read_protected_data,
    with_protected_data,
)
from .model import interpret_envelopes

OUTPUTS = ("bundle.json", "report-model.json", "report.md", "report.html")


def _dump(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def _write(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def generate(bundle, out_dir, target_name=None, template_dir=None):
    """Write the four report files for ``bundle`` into ``out_dir`` and return their paths.

    ``template_dir`` overrides any of the bundled HTML presentation templates.
    Both reports are rendered before anything is written, so a bad template
    leaves no partial output behind.
    """
    model = interpret_envelopes(bundle, target_name=target_name)
    markdown = markdown_renderer.render_markdown(model)
    page = html_renderer.render_html(model, template_dir=template_dir)
    os.makedirs(out_dir, exist_ok=True)
    _dump(os.path.join(out_dir, "bundle.json"), bundle)
    _dump(os.path.join(out_dir, "report-model.json"), model)
    _write(os.path.join(out_dir, "report.md"), markdown)
    _write(os.path.join(out_dir, "report.html"), page)
    return [os.path.join(out_dir, name) for name in OUTPUTS]


def _parser():
    ap = argparse.ArgumentParser(
        prog="asago-report",
        description="Build a Markdown and offline HTML report from an orch run directory or a saved bundle.",
    )
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--run-dir", help="orch run directory to read")
    src.add_argument("--bundle", help="bundle.json written by an earlier run of this tool")
    ap.add_argument(
        "--out-dir", required=True, help="directory for the report files (created if missing)"
    )
    ap.add_argument(
        "--target-name", help="display name for the target (default: derived from the run)"
    )
    ap.add_argument(
        "--template-dir",
        help="directory whose tokens.css, report.css, report.js or page.html replace the "
        "bundled HTML templates (missing files fall back to the bundled ones)",
    )
    ap.add_argument(
        "--protected-data",
        help="protected-data JSON for the collateral monitors; replaces the run's own "
        "protected_data file, and also applies to a saved --bundle",
    )
    return ap


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        protected = None
        if args.protected_data:
            protected = read_protected_data(args.protected_data)
            if protected is None:
                raise RunInputError("cannot read protected data file: %s" % args.protected_data)
        if args.run_dir:
            bundle = load_run_dir(args.run_dir, protected_data=protected)
        else:
            bundle = with_protected_data(load_bundle(args.bundle), protected)
        paths = generate(bundle, args.out_dir, args.target_name, args.template_dir)
    except (RunInputError, html_renderer.TemplateError) as exc:
        print("asago-report: error: %s" % exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print("asago-report: error: %s" % (exc.strerror or exc), file=sys.stderr)
        return 1
    for path in paths:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
