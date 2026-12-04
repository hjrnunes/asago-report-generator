# asago-report-generator

Stateless report generator: run directory to bundle to report model to Markdown and HTML.

- `src/asago_report_generator/loader.py`: reads a run directory into the bundle. Every stage directory is optional. Strips absolute paths.
- `src/asago_report_generator/model.py`: `interpret_envelopes(bundle)` builds the `asago-report-model-v1` dict. Classification is rule-based on events and the tool inventory; never key on scenario ids.
- `src/asago_report_generator/markdown_renderer.py`: Markdown from the model.
- `src/asago_report_generator/html_renderer.py`: offline single-file HTML (Brief, Workbench, Audit views).
- `src/asago_report_generator/miniyaml.py`: block-style YAML subset reader.
- `src/asago_report_generator/cli.py`: `asago-report`.

Rules:

- Runtime dependencies stay empty. Use the standard library only.
- The model is plain JSON data. Renderers read the model, never the run directory.
- Output is deterministic for a given bundle (the generation time lives in the bundle).
- The HTML stays offline: no external URLs, no network, inline script allowed only through the hash in the Content-Security-Policy.
- Output carries no absolute machine paths and no secrets.
- Tests use fictional tool and domain names. The real-run test must skip when the run directory is absent.
- Commands: `uv run pytest -q`, `uv run ruff check src tests`, `uv run ruff format --check src tests`.
