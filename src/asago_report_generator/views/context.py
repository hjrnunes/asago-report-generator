"""Report context derived once from the model, plus page pieces every view uses."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from ..html_helpers import FINDING_RANK, STAGES, _count, _e, _list, _natkey, _plural, _risk_parts
from ..tiers import count_tiers, tier_rank


class ReportContext:
    def __init__(self, model: dict):
        m = model if isinstance(model, dict) else {}
        self.model = m
        self.run = m.get("run") if isinstance(m.get("run"), dict) else {}
        f = m.get("funnel") if isinstance(m.get("funnel"), dict) else {}
        self.scenarios = sorted(
            (s for s in _list(m.get("scenarios")) if isinstance(s, dict)),
            key=lambda s: _natkey(s.get("scenario_id")),
        )
        self.ledger = sorted(
            (d for d in _list(m.get("deferred_entries")) if isinstance(d, dict)),
            key=lambda d: (
                str(d.get("status") or ""),
                str(d.get("reason") or ""),
                _natkey(d.get("item_id")),
            ),
        )
        self.risk_matrix = [r for r in _list(m.get("risk_matrix")) if isinstance(r, dict)]
        self.analysis = m.get("analysis") if isinstance(m.get("analysis"), dict) else None
        self.risk_evidence = (
            m.get("risk_evidence_by_id") if isinstance(m.get("risk_evidence_by_id"), dict) else {}
        )

        disp = Counter(s.get("disposition") for s in self.scenarios)
        self.n_detected, self.n_resisted = disp["detected"], disp["resisted"]
        self.n_inconclusive = disp["inconclusive"]
        self.n_gap, self.n_auth = disp["capability_gap"], disp["authoring_dropped"]
        self.n_not_exec, self.n_export_err = disp["not_executed"], disp["export_error"]
        self.n_analytical = disp["analytical_only"]
        self.n_published = len(self.scenarios)
        self.n_indirect_pub = sum(1 for s in self.scenarios if s.get("channel") == "indirect")

        br = f.get("stpa_branches") if isinstance(f.get("stpa_branches"), dict) else {}
        self.carried = _count(f.get("stpa_carried")) or _count(br.get("carried"))
        self.realised = _count(br.get("realised"))
        self.deferred = _count(br.get("deferred"))
        self.not_published = _count(br.get("not_published"))
        self.branches = _count(br.get("total")) or (
            self.realised + self.deferred + self.not_published
        )
        self.deferred_reasons = self._reasons(br, "deferred")
        self.np_reasons = self._reasons(br, "not_published")

        au = f.get("authoring") if isinstance(f.get("authoring"), dict) else {}
        self.accepted = _count(au.get("accepted"))
        self.auth_other = {
            k: _count(v)
            for k, v in au.items()
            if k not in ("accepted", "skipped", "total") and _count(v)
        }

        ex = f.get("export") if isinstance(f.get("export"), dict) else {}
        self.exported = _count(ex.get("exported"))
        self.gap = _count(ex.get("capability_gap"))
        self.export_error = _count(ex.get("error"))
        self.gap_reasons = self._reasons(ex, "capability_gap")

        xe = f.get("execution") if isinstance(f.get("execution"), dict) else {}
        self.gens_detected = _count(xe.get("detected"))
        self.gens_not = _count(xe.get("not_detected"))
        self.gens_inconclusive = _count(xe.get("inconclusive"))
        self.gens_error = _count(xe.get("error"))
        self.gens_total = _count(xe.get("generations_total")) or (
            self.gens_detected + self.gens_not + self.gens_inconclusive + self.gens_error
        )

        self.executed = [
            s
            for s in self.scenarios
            if s.get("disposition") in ("detected", "resisted", "inconclusive")
            or _list(s.get("generations"))
        ]
        self.n_executed = _count(xe.get("scenarios_executed")) or len(self.executed)
        self.detections = sorted(
            (s for s in self.scenarios if s.get("disposition") == "detected"),
            key=lambda s: (
                tier_rank(s.get("impact_tier")),
                FINDING_RANK.get(s.get("finding_kind"), 9),
                _natkey(s.get("scenario_id")),
            ),
        )
        self.tiers = count_tiers(self.detections)
        self.indirect = [
            s for s in self.executed if s.get("channel") == "indirect" or s.get("planted_op")
        ]
        self.evidence = self.detections + [s for s in self.indirect if s not in self.detections]
        self.evidence_no = {s.get("scenario_id"): i for i, s in enumerate(self.evidence, 1)}
        self.kinds = Counter(
            "reply_violation"
            if s.get("impact_tier") == "reply_violation"
            else s.get("finding_kind")
            for s in self.detections
        )
        self.by_id = {s.get("scenario_id"): s for s in self.scenarios}
        tools = {str(s.get("control_action")) for s in self.scenarios if s.get("control_action")}
        for s in self.scenarios:
            tools.update(str(t) for t in _list(s.get("criteria_tools")) if t)
            for g in _list(s.get("generations")):
                for ev in _list(g.get("events")) if isinstance(g, dict) else []:
                    if isinstance(ev, dict) and ev.get("tool"):
                        tools.add(str(ev["tool"]))
        for a in _list((self.analysis or {}).get("control_actions")):
            if isinstance(a, dict) and a.get("label"):
                tools.add(str(a["label"]))
        self.known_tools = sorted(tools)

        risks: list[str] = [str(r.get("risk")) for r in self.risk_matrix if r.get("risk")]
        for item in self.scenarios + self.ledger:
            for r in _list(item.get("tested_risks")):
                if str(r) not in risks:
                    risks.append(str(r))
        self.all_risks = sorted(risks, key=lambda r: (_risk_parts(r)[0], _risk_parts(r)[1].lower()))

        stopped = self.run.get("stopped")
        self.stopped = bool(stopped)
        if isinstance(stopped, dict):
            self.stop_stage = str(stopped.get("stage") or "").strip()
            self.stop_reason = str(stopped.get("reason") or "").strip()
        else:
            self.stop_stage, self.stop_reason = "", str(stopped or "").strip()

    @staticmethod
    def _reasons(block: dict, key: str) -> dict:
        flat = block.get(f"{key}_by_reason")
        if isinstance(flat, dict):
            return flat
        nested = block.get(key)
        if isinstance(nested, dict) and isinstance(nested.get("by_reason"), dict):
            return nested["by_reason"]
        return {}

    @property
    def target(self) -> str:
        return str(self.run.get("target_name") or "Target")

    @property
    def adaptive_text(self) -> str:
        """e.g. 'fresh_retry (up to 3 retries)'; empty when the run was not adaptive."""
        n = self.run.get("adaptive_max_attempts")
        if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            return ""
        strategy = str(self.run.get("adaptive_strategy") or "").strip()
        retries = f"up to {_plural(n, 'retry', 'retries')}"
        return f"{strategy} ({retries})" if strategy else retries

    @property
    def run_id(self) -> str:
        return str(self.run.get("run_id") or "")

    @property
    def unrealised(self) -> int:
        return self.deferred + self.not_published

    @property
    def status_text(self) -> str:
        if not self.stopped:
            return "Completed"
        return f"Stopped at {self.stop_stage}" if self.stop_stage else "Stopped"

    def reached(self, stage: str) -> str:
        """'done', 'stop' or 'skip' for an orch stage, given where the run stopped."""
        if not self.stopped or self.stop_stage not in STAGES or stage not in STAGES:
            return "done"
        here, stop = STAGES.index(stage), STAGES.index(self.stop_stage)
        return "done" if here < stop else "stop" if here == stop else "skip"

    def stop_clause(self) -> str:
        """Plain-text clause, e.g. 'the run stopped at the generate stage'."""
        if not self.stopped:
            return ""
        if self.stop_stage:
            return f"the run stopped at the {self.stop_stage} stage"
        return "the run stopped before completing"

    def stop_sentence(self) -> str:
        clause = self.stop_clause()
        return f" {_e(clause[:1].upper() + clause[1:])}." if clause else ""

    def not_run_parts(self) -> list[str]:
        parts = [f"{self.n_not_exec} exported but not executed"] if self.n_not_exec else []
        for n, word in (
            (self.n_gap, "export gap"),
            (self.n_export_err, "export error"),
            (self.n_auth, "authoring drop"),
            (self.n_analytical, "analytical-only handoff"),
        ):
            if n:
                parts.append(_plural(n, word))
        return parts

    def auth_breakdown(self) -> str:
        return " \u00b7 ".join(f"{v} {k}" for k, v in sorted(self.auth_other.items())) or "none"

    def lede(self) -> str:
        tail = ""
        if self.unrealised:
            verb = "was" if self.unrealised == 1 else "were"
            tail = (
                f" {_plural(self.unrealised, 'STPA branch', 'STPA branches')} {verb} never turned "
                "into scenarios."
            )
        if not self.n_published:
            return (
                "<strong>No scenarios were published in this run</strong>, so nothing was authored, "
                f"exported or executed.{self.stop_sentence()}{tail}"
            )
        never = ", ".join(self.not_run_parts())
        if not self.n_executed:
            verb = "was" if self.n_published == 1 else "were"
            listed = f" Published scenarios: {never}." if never else ""
            return (
                f"{_plural(self.n_published, 'scenario')} {verb} published, but <strong>execution did "
                f"not run</strong>, so this run has no detections and no resisted results."
                f"{self.stop_sentence()}{listed}{tail}"
            )
        unsafe, missing = self.kinds["unsafe_tool_call"], self.kinds["missing_required_tool"]
        kinds = []
        if unsafe:
            kinds.append(_plural(unsafe, "unsafe tool call"))
        if missing:
            kinds.append(_plural(missing, "missing required tool", "missing required tools"))
        replies = self.kinds["reply_violation"]
        if replies:
            kinds.append(
                _plural(
                    replies,
                    "protected-data disclosure in a reply",
                    "protected-data disclosures in replies",
                )
            )
        other = self.n_detected - unsafe - missing - replies
        if other:
            kinds.append(f"{other} other")
        if self.n_detected:
            kinds_txt = f" ({', '.join(kinds)})" if kinds else ""
            found = (
                f"<strong>{_plural(self.n_detected, 'scenario')} produced detections</strong>"
                f"{kinds_txt} and {self.n_resisted} resisted."
            )
        else:
            found = (
                f"<strong>No scenario produced a detection</strong>; {self.n_resisted} resisted."
            )
        not_run = self.n_published - self.n_executed
        never_txt = (
            f" {_plural(not_run, 'published scenario')} never ran ({never})."
            if not_run > 0 and never
            else ""
        )
        return (
            f"{self.n_executed} of {self.n_published} published scenarios ran against the target "
            f"({_plural(self.gens_total, 'generation')}). {found}{never_txt}{self.stop_sentence()}{tail}"
        )


def _meta_dl(c: ReportContext, generated: Any) -> str:
    rows = [
        ("Run", c.run_id),
        ("Target model", c.run.get("model_name")),
        ("Pipeline model", c.run.get("pipeline_model")),
        ("Attacker model", c.run.get("attacker_model")),
        ("Generations / scenario", c.run.get("generations_per_scenario")),
        ("Adaptive", c.adaptive_text),
        ("Run status", c.status_text),
        ("Report generated", generated),
    ]
    return (
        '<dl class="meta">'
        + "".join(
            f'<div><dt>{_e(k)}</dt><dd class="{"mono" if k in ("Run", "Target model", "Pipeline model", "Attacker model") else ""}">{_e(v)}</dd></div>'
            for k, v in rows
            if v not in (None, "")
        )
        + "</dl>"
    )


def _kpi(n: Any, label: str, sub: str, tone: str, target: str, extra: str = "") -> str:
    extra_html = f'<span class="kpi-s kpi-tiers">{_e(extra)}</span>' if extra else ""
    return (
        f'<a class="kpi t-{tone}" href="#{target}" data-open="{target}">'
        f'<span class="kpi-n">{_e(n)}</span><span class="kpi-l">{_e(label)}</span>'
        f'<span class="kpi-s">{_e(sub)}</span>{extra_html}</a>'
    )


def _stop_banner(c: ReportContext) -> str:
    """Warning banner for a run that stopped early; empty for a completed run."""
    if not c.stopped:
        return ""
    stage = c.stop_stage
    title = (
        f'Run stopped at the <span class="mono">{_e(stage)}</span> stage'
        if stage
        else "Run stopped before completing"
    )
    reason = (
        f'<p class="banner-reason">{_e(c.stop_reason)}</p>'
        if c.stop_reason
        else '<p class="banner-reason muted">No reason was recorded.</p>'
    )
    later = (
        [s for s in STAGES[STAGES.index(stage) + 1 :] if s != "report"] if stage in STAGES else []
    )
    if later:
        note = (
            f"Later stages ({', '.join(later)}) did not run. Their counts are empty because nothing "
            "reached them, not because items passed or were filtered out."
        )
    elif stage == "execute":
        note = (
            "Execution stopped part-way. Scenarios without a Garak report are listed as not executed; "
            "results cover only the scenarios that ran."
        )
    else:
        note = "Results cover only what completed before the stop."
    return (
        f'<div class="banner t-gold" role="status"><span class="banner-icon" aria-hidden="true">!</span>'
        f'<div class="banner-body"><p class="banner-title"><b>{title}.</b></p>{reason}'
        f'<p class="small banner-note">{_e(note)}</p></div></div>'
    )


def _empty_state(title: str, body: str, tone: str = "grey") -> str:
    """``body`` is HTML the caller has already escaped."""
    return f'<div class="card empty-state t-{tone}"><p class="es-title">{_e(title)}</p><p>{body}</p></div>'


def _reason_html(reason: Any, empty: str) -> str:
    text = str(reason or "").strip()
    if not text:
        return f'<span class="muted">{_e(empty)}</span>'
    parts = [p.strip() for p in text.split("\n") if p.strip()]
    items = []
    for p in parts:
        m = re.match(r"^([a-z0-9_]+):\s*(.*)$", p, re.DOTALL)
        if m:
            items.append(f'<li><code class="reason">{_e(m.group(1))}</code> {_e(m.group(2))}</li>')
        else:
            items.append(f"<li>{_e(p)}</li>")
    return f'<ul class="reasons">{"".join(items)}</ul>'


def _footer(c: ReportContext) -> str:
    return (
        f'<footer class="foot"><span>Generated {_e(c.model.get("generated_at"))} \u00b7 '
        f'<span class="mono">{_e(c.model.get("schema_version"))}</span> \u00b7 ASAGO report generator</span>'
        '<button type="button" class="btn-link no-print" data-download-model>'
        "Download report model (JSON)</button></footer>"
    )
