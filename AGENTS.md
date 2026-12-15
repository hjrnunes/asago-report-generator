# asago-report-generator

Stateless report generator: run directory to bundle to report model to Markdown and HTML.

- `src/asago_report_generator/loader.py`: reads a run directory into the bundle. Every stage directory is optional. The tool inventory comes from the first of: `RUN.yaml` `target_profile` (inside the run), `inputs/target-profile.json`, `inputs/target-profile/target-profile.json`, the first `04-packages/*/inputs.json` `inventory`. Strips absolute paths.
- `src/asago_report_generator/model.py`: `interpret_envelopes(bundle)` builds the `asago-report-model-v1` dict. Classification is rule-based on events and the tool inventory; never key on scenario ids.
- `src/asago_report_generator/collateral.py`: deterministic collateral monitors (protected value in a reply, forbidden argument in a call, state change when the oracle names none). Hits live in `model["collateral"]`, `summary["collateral_findings"|"collateral_notices"]` and each scenario's `collateral_hits`; they never change a disposition or the detected counts. A `without_prior` oracle on a mutating tool whose scenario ended `resisted` still gets a `notice` (`mutating_tool_executed_after_prior_read`) when that tool ran and succeeded. Inputs come from the run's `protected_data` file or `--protected-data`; the path never enters the bundle or any report.
- Model additions for the UX views: each scenario carries `attack_path`, `gherkin` (from the handoff, else the `.feature` file), `channel_display` and `is_canary_probe` (a passive `append_text` marker judged on the reply and not declared indirect; its marker is in `canary_marker` and its events carry `canary`). `run` carries `pipeline_model` and, for adaptive runs, `attacker_model` (names only).
- `src/asago_report_generator/tiers.py`: impact tiers for detected findings (rank, label, tone, breakdown text), shared by the model and every renderer.
- `src/asago_report_generator/analysis_model.py`: pure interpretation of the map and analyse envelopes into `model["analysis"]` and per-scenario STPA lineage. It also builds the traceability roll-ups: `policy_sections` (policy section to risks), `operational_rules` (`RC-*` to use-case sentences, UCAs, requirements and scenarios) and the per-scenario `policy_clauses` and `operational_rules`, plus the top-level `risk_evidence_by_id` (mapper grounding and cited clauses once per tested risk; scenarios do not repeat it). Clauses carry document basenames only. Absent envelopes leave the model unchanged.
- `src/asago_report_generator/compact.py`: `compact_model` (last step of `interpret_envelopes`) keeps repeated scenario text out of the model: executed scenarios and generations carry `system_prompt_id` into top-level `system_prompts_by_id` (unexecuted scenarios carry no system prompt; `run.system_prompt` still holds the shared one), and scenarios carry `operational_rule_ids` / `policy_clause_ids` into `operational_rules_by_id` / `policy_clauses_by_id`. `expand_model` is the inverse; both renderers call it first, so legacy models with inline `system_prompt`, `operational_rules` and `policy_clauses` render unchanged. The Workbench also stores blocks that several panes repeat once in a `<template>` (`data-frag` placeholders that `report.js` hydrates when a pane is shown or printed). The loader replaces authoring-call transcripts in `failure_evidence.attempts[]` with size and hash stubs.
- `src/asago_report_generator/markdown_renderer.py`: Markdown from the model.
- `src/asago_report_generator/html_renderer.py`: offline single-file HTML. Loads the templates, fills the `page.html` slots and sets the script hash.
- `src/asago_report_generator/views/`: Python builders for the Brief, Analysis, Workbench and Audit views, with `context.py` (derived counts), `evidence.py` (shared fragments), `funnel.py` (the pipeline funnel) and `stpa.py` (shared STPA fragments). `html_helpers.py` holds escaping and labels.
- `src/asago_report_generator/templates/`: `tokens.css`, `report.css`, `report.js`, `page.html`. Presentation lives here, not in Python strings. `--template-dir` overrides any of them.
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
