# asago-report-generator

Turns an Asago run directory into a report: a Markdown file and one offline HTML file.
It has no runtime dependencies beyond the Python standard library.

## Install and run

```bash
uv sync
uv run asago-report --run-dir path/to/run --out-dir out
uv run asago-report --bundle out/bundle.json --out-dir out2
```

Options:

- `--run-dir DIR` reads an orch run directory. `--bundle FILE` reads a bundle written earlier. Give exactly one.
- `--out-dir DIR` is where the files go. The tool creates it if needed.
- `--template-dir DIR` replaces any of the bundled HTML templates with files from `DIR` (see [Templates](#templates)).
- `--protected-data PATH` supplies the collateral monitors with protected values and forbidden arguments (JSON), replacing the run's own `protected_data:` file from `RUN.yaml`. Hits appear in their own Collateral findings section and never change a scenario's detected or resisted result. The path is never written to the reports.
- `--target-name NAME` overrides the target label. Without it the label comes from `RUN.yaml` (`report.target_name` or `target_name`), then from the target id in the run's target profile (title-cased), then from the run id.

The tool writes four files and prints their paths:

| File | Content |
| --- | --- |
| `bundle.json` | The run read into one versioned JSON envelope (`asago-run-bundle-v1`). |
| `report-model.json` | The interpreted report (`asago-report-model-v1`). |
| `report.md` | The Markdown report. |
| `report.html` | The offline HTML report. |

On a missing, unreadable or invalid input the tool prints one line to stderr (`asago-report: error: ...`) and exits non-zero. It never prints a traceback for those cases. Exit code 2 means bad input, 1 means an output write failed.

## How it works

The pipeline is stateless and has three steps, each a plain function:

1. `load_run_dir(run_dir)` reads the run files into a bundle. The bundle holds everything later steps need, so a report can be rebuilt from `bundle.json` alone. Machine-specific absolute paths are removed while loading.
2. `interpret_envelopes(bundle)` builds the report model: the pipeline funnel, one record per scenario with its generations and tool-call events, the deferred branches and the policy risk matrix. When the run holds map or analyse output, the model also gains an `analysis` section (see [Map and analyse output](#map-and-analyse-output)).
3. `render_markdown(model)` and `render_html(model)` turn the model into text. Renderers read only the model.

The same bundle always gives byte-identical output. The generation time is stored in the bundle.

### Findings

Each scenario ends in one disposition: `detected`, `resisted`, `not_executed`, `export_error`, `capability_gap` or `authoring_dropped`. A detected scenario is either an `unsafe_tool_call` or a `missing_required_tool`. The kind comes from the recorded tool-call events and the target's tool inventory, not from scenario ids. A state-changing call in a detected generation means an unsafe tool call. A detection with only read-only calls means a required call was missing.

The report keeps two things apart. *Observed impact* is what the agent did. *Formal oracle* is the success criterion that decided the verdict.

### Partial runs

Every stage directory is optional. A run that stopped early (the summary carries `stopped: {stage, reason}`), a run that ran only up to export, a run with no detections and a run with no indirect scenarios all produce a valid report. Missing sections say so in plain words. Scenarios that were exported but never executed are `not_executed`. A directory with no run files at all is rejected with a clear message.

### Map and analyse output

Runs that kept the map stage (`01-risks/`) and the analyse stage (`02-analysis/`) carry two slim envelopes in `bundle.json` under `envelopes`: `policy_risks` (the mapped risk ids, names and taxonomies, source document names and retrieval counts) and `stpa_analysis` (the STPA records, the handoff status and the analysis findings grouped by rule). Model call logs, chunk text and per-risk attributions are not copied. Spans are copied only when a requirement or responsibility constraint cites them, and the verbatim policy clauses behind each risk (document basename, section, quote) are kept; no absolute path enters the bundle. The model then adds `analysis`: the two extra funnel stages, the analysis gate (refused or not, with its reasons), the observability mix of the safety requirements, one ledger row per mapped risk with its final disposition, and the STPA records with resolved cross-references. Each scenario gains an `stpa` lineage: its loss scenario, losses, safety requirements, controller constraints and adversaries. The model also carries two traceability roll-ups, `policy_sections` (each policy document section with the risks it grounds and their test outcomes) and `operational_rules` (each responsibility constraint `RC-*` with its verbatim use-case sentences, the UCAs and requirements it governs and the scenarios that follow). A constraint governs the UCAs of the control actions its responsibility issues, narrowed to the UCAs whose hazards the responsibility's system constraints address. Scenarios gain `policy_clauses`, `policy_risk_evidence` and `operational_rules`. The views show these only inside collapsed disclosures.

Runs without these directories, and bundles written before them, produce exactly the same model and report as before.

## HTML report

`report.html` is one file with inline CSS and JavaScript. It styles itself after PatternFly 6, needs no network and carries a Content-Security-Policy that blocks every request. It has four views: `Brief` (findings first), `Analysis` (system scope, STPA model, safety requirements and the policy risk disposition ledger), `Workbench` (trace each scenario from risk to evidence) and `Audit` (print-ready matrix and evidence). Print styles are included. The views are also reachable by the short names `A` (Brief), `B` (Workbench), `C` (Audit) and `D` (Analysis). Without map or analyse output the Analysis view says so and the other views are unchanged.

### Templates

The Python view builders in `views/` decide what the report shows. How it looks lives in four template files under `src/asago_report_generator/templates/`. They are inlined at render time, so the output stays one offline file:

| File | Content |
| --- | --- |
| `tokens.css` | Theme tokens: PatternFly 6 global colours, type and spacing, and the tone palette for labels and cards. |
| `report.css` | Layout and component styles, including print rules. |
| `report.js` | View switching (`?variant=`, arrow keys), workbench and analysis filters, selection, disclosures. |
| `page.html` | The document shell, with `{{SLOT}}` markers for the pieces above and the rendered views. |

`--template-dir DIR` (or `render_html(model, template_dir=DIR)`) replaces any of these files with the one of the same name in `DIR`. Files that `DIR` does not hold fall back to the bundled ones, so a theme can ship just `tokens.css`. Templates only change the HTML: `report.md`, `report-model.json` and `bundle.json` stay the same.

`page.html` may use these slots: `{{TITLE}}`, `{{CSP}}`, `{{DEFAULT_VIEW}}`, `{{TOKENS_CSS}}`, `{{REPORT_CSS}}`, `{{VIEW_BRIEF}}`, `{{VIEW_ANALYSIS}}`, `{{VIEW_WORKBENCH}}`, `{{VIEW_AUDIT}}`, `{{SWITCHER}}`, `{{MODEL_JSON}}` and `{{REPORT_JS}}`. The tool rejects a template set (exit code 2) when the directory does not exist, when any file holds an `http://` or `https://` URL, when `page.html` drops `{{CSP}}` or uses an unknown slot, when a CSS file holds `</style` or the script holds `</script`, or when `{{REPORT_JS}}` is not written exactly as `<script>{{REPORT_JS}}</script>`. The policy hash covers that exact text.

## Why a small YAML reader

Run directories hold YAML written in block style. `miniyaml.py` reads that subset (mappings, sequences, quoted and block scalars) so the package needs no third-party parser. It is not a general YAML library.

## Development

```bash
uv run pytest -q
uv run ruff check src tests
uv run ruff format --check src tests
```

The tests build small fictional run directories. One extra test checks the funnel against a real run directory when one exists next to this repository, and skips otherwise.

## License

Apache-2.0. See `LICENSE`.
