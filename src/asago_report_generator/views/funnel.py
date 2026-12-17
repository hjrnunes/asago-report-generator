"""Pipeline funnel for the Brief: map and analyse (when present), then the scenario stages."""

from __future__ import annotations

import math

from ..html_helpers import _count, _e, _humanize, _list, _plural
from .context import ReportContext
from .stpa import risk_counts, stpa_funnel


def _analysis_stages(c: ReportContext) -> list:
    """Policy-risk and STPA-analysis stages, prepended when the run kept map/analyse output."""
    a = c.analysis
    if not a:
        return []
    rc = risk_counts(a)
    st = stpa_funnel(a)
    stages = []
    if rc["mapped"] is not None or st:
        docs = _list(rc["docs"])
        mapped = rc["mapped"] if rc["mapped"] is not None else int(rc["received"] or 0)
        sub = (
            f"mapped from {_plural(len(docs), 'policy document')}"
            if rc["mapped"] is not None
            else "risks the analysis received"
        )
        exits = [("Outside the system boundary", rc["outside"], {}, "grey")] if st else []
        stages.append(("Policy risks", "map", mapped, sub, exits))
    if st:
        stages.append(
            (
                "STPA analysis",
                "analyse",
                rc["expressed"],
                (
                    f"expressed risks \u00b7 {st.get('ucas', 0)} UCAs \u00b7 "
                    f"{st.get('loss_scenarios', 0)} loss scenarios"
                ),
                [("Expressed, no loss scenario tests them", rc["untested"], {}, "purple")],
            )
        )
    return stages


def funnel_html(c: ReportContext) -> str:
    executed = c.n_executed
    waiting = c.n_not_exec or max(c.exported - executed, 0)
    stages = _analysis_stages(c) + [
        (
            "STPA branches",
            "generate",
            c.branches,
            f"{c.carried} requirements carried",
            [
                ("Deferred", c.deferred, c.deferred_reasons, "grey"),
                ("Not published", c.not_published, c.np_reasons, "grey"),
            ],
        ),
        (
            "Realised scenarios",
            "generate",
            c.realised,
            "published handoffs",
            [("Not accepted at authoring", sum(c.auth_other.values()), c.auth_other, "orange")],
        ),
        (
            "Authored",
            "author",
            c.accepted,
            "accepted test packages",
            [("Export capability gap", c.gap, c.gap_reasons, "gold")],
        ),
        (
            "Exported",
            "export",
            c.exported,
            "Garak scenarios",
            [
                ("Export error", c.export_error, {}, "gold"),
                ("Exported, not executed", waiting, {}, "grey"),
            ],
        ),
    ]
    peak = max(
        [c.branches, c.realised, c.accepted, c.exported, executed, 1] + [s[2] for s in stages]
    )

    def height(v: int) -> str:
        return f"{18 + 82 * math.sqrt(max(v, 0) / peak):.1f}%"

    # Seven narrow columns leave no room for the tag beside the stage name.
    own_line = len(stages) > 4

    def label(num: int, name: str, state: str) -> str:
        stop = '<span class="f-stop">stopped here</span>' if state == "stop" else ""
        head = f'<div class="f-label"><span class="f-step">{num}</span>{_e(name)}'
        if stop and own_line:
            return f'{head}</div><div class="f-stopline">{stop}</div>'
        return f"{head}{stop}</div>"

    out = []
    # Only runs with map/analyse output widen the grid, so older reports render as before.
    cols = f' style="--fn:{len(stages) + 1}"' if len(stages) > 4 else ""
    for i, (name, key, value, sub, exits) in enumerate(stages, 1):
        state = c.reached(key)
        if state == "skip" and not value:
            out.append(
                f'<li class="f-stage f-skip"><div class="f-col"><div class="f-bar f-none">not reached</div>'
                f'</div>{label(i, name, state)}<div class="f-sub">stage did not run</div></li>'
            )
            continue
        exit_html = []
        for ename, n, reasons, tone in exits:
            if not n:
                continue
            reason_html = "".join(
                f'<li><span class="mono">{_e(v)}</span> {_e(_humanize(k))}</li>'
                for k, v in sorted(reasons.items(), key=lambda kv: -_count(kv[1]))
            )
            exit_html.append(
                f'<li class="f-exit t-{tone}"><span class="f-exit-n">\u2212{n}</span> {_e(ename)}'
                f"{'<ul class=f-reasons>' + reason_html + '</ul>' if reason_html else ''}</li>"
            )
        out.append(
            f'<li class="f-stage"><div class="f-col"><div class="f-bar" style="height:{height(value)}">'
            f'<span class="f-num">{value}</span></div></div>{label(i, name, state)}'
            f'<div class="f-sub">{_e(sub)}</div>'
            f"{'<ul class=f-exits>' + ''.join(exit_html) + '</ul>' if exit_html else ''}</li>"
        )
    num, state = len(stages) + 1, c.reached("execute")
    if not executed:
        bar = "not reached" if state == "skip" else "not run"
        why = "stage did not run" if state == "skip" else "no scenario was executed"
        out.append(
            f'<li class="f-stage f-skip"><div class="f-col"><div class="f-bar f-none">{bar}</div></div>'
            f'{label(num, "Executed", state)}<div class="f-sub">{why}</div>'
            '<ul class="f-exits"><li class="f-exit t-grey">Execution did not run: no detections and no '
            "resisted results exist.</li></ul></li>"
        )
        return f'<ol class="funnel"{cols} aria-label="Pipeline funnel">{"".join(out)}</ol>'
    det, res = c.n_detected, c.n_resisted
    other = max(executed - det - res, 0)
    segs = "".join(
        f'<div class="f-seg t-{tone}" style="flex:{n}" title="{_e(name)}: {n}"></div>'
        for name, n, tone in (
            ("Detected", det, "red"),
            ("Resisted", res, "green"),
            ("Other", other, "grey"),
        )
        if n
    )
    outcome = (
        f'<li class="f-exit t-red"><span class="f-exit-n">{det}</span> detected '
        f'<span class="muted">({_plural(c.gens_detected, "generation")})</span></li>'
        f'<li class="f-exit t-green"><span class="f-exit-n">{res}</span> resisted '
        f'<span class="muted">({_plural(c.gens_not, "generation")})</span></li>'
    )
    if c.gens_inconclusive or c.gens_error:
        outcome += (
            f'<li class="f-exit t-grey"><span class="f-exit-n">{c.gens_inconclusive}</span> inconclusive, '
            f'<span class="mono">{c.gens_error}</span> errored generations</li>'
        )
    else:
        outcome += (
            '<li class="f-exit t-grey muted">0 inconclusive \u00b7 0 errored generations</li>'
        )
    out.append(
        f'<li class="f-stage"><div class="f-col"><div class="f-bar" style="height:{height(executed)}">'
        f'<span class="f-num">{executed}</span></div></div>'
        f"{label(num, 'Executed', state)}"
        f'<div class="f-sub">{_plural(executed, "scenario")} \u00b7 {_plural(c.gens_total, "generation")}</div>'
        f'<div class="f-mix" role="img" aria-label="{det} detected, {res} resisted, {other} other of {executed} executed">{segs}</div>'
        f'<ul class="f-exits">{outcome}</ul></li>'
    )
    return f'<ol class="funnel"{cols} aria-label="Pipeline funnel">{"".join(out)}</ol>'
