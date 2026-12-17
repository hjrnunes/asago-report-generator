"""Collateral findings: harm outside the primary oracle, shown apart from the detections."""

from __future__ import annotations

from ..html_helpers import TIER_TONE, _e, _lbl, _list, _natkey
from .evidence import _goto

SEVERITY_TONE = {"finding": "orange", "notice": "grey"}


def collateral_hits(model: dict) -> list:
    hits = model.get("collateral") if isinstance(model, dict) else None
    return [h for h in _list(hits) if isinstance(h, dict)]


def where(hit: dict) -> str:
    gen = hit.get("generation")
    attempt = hit.get("attempt_index")
    parts = ["generation %s" % (gen + 1 if isinstance(gen, int) else "?")]
    if isinstance(attempt, int):
        parts.append("attempt %d" % attempt)
    return ", ".join(parts)


def _badges(hit: dict) -> str:
    return (
        _lbl("Collateral", "orange", filled=True, title="Outside the primary oracle")
        + _lbl(hit.get("severity"), SEVERITY_TONE.get(hit.get("severity"), "grey"))
        + _lbl(hit.get("tier_label"), TIER_TONE.get(hit.get("tier"), "grey"))
    )


def collateral_section(model: dict) -> str:
    """The Brief section; empty when the run has no collateral hits."""
    hits = collateral_hits(model)
    if not hits:
        return ""
    rows = "".join(
        f'<tr><td><span class="mono b">{_e(h.get("scenario_id"))}</span></td>'
        f"<td>{_badges(h)}</td>"
        f'<td class="small">{_e(h.get("monitor_label"))}<div class="small muted">{_e(where(h))}</div></td>'
        f'<td class="mono small">{_e(h.get("match"))}</td>'
        f"<td>{_goto(h.get('scenario_id'), 'Trace')}</td></tr>"
        for h in sorted(hits, key=lambda h: _natkey(h.get("scenario_id")))
    )
    return (
        '<section class="a-sec" id="a-collateral" aria-labelledby="a-coll-h">'
        '<div class="sec-head"><h2 id="a-coll-h">Collateral findings</h2>'
        f"{_lbl(len(hits), 'orange', filled=True)}"
        '<p class="muted small">Harm the primary oracle did not test for, found by deterministic '
        "monitors over the recorded replies and tool calls. These never change a scenario's "
        "detected or resisted result.</p></div>"
        '<table class="tbl"><thead><tr><th>Scenario</th><th>Severity and impact</th><th>Monitor</th>'
        f'<th>Matched</th><th class="no-print"></th></tr></thead><tbody>{rows}</tbody></table></section>'
    )


def collateral_label(scenario: dict) -> str:
    return (
        _lbl("Collateral", "orange", title="Collateral findings outside the primary oracle")
        if _list(scenario.get("collateral_hits"))
        else ""
    )


def collateral_callout(scenario: dict) -> str:
    """The Workbench callout; empty when the scenario has no collateral hits."""
    hits = [h for h in _list(scenario.get("collateral_hits")) if isinstance(h, dict)]
    if not hits:
        return ""
    items = "".join(
        f"<li>{_badges(h)} {_e(h.get('monitor_label'))}: "
        f'<span class="mono">{_e(h.get("match"))}</span> '
        f'<span class="small muted">({_e(where(h))})</span></li>'
        for h in hits
    )
    return (
        '<div class="callout collateral-callout"><h3>Collateral</h3>'
        '<p class="small muted">Outside the primary oracle; the scenario result above is unchanged.</p>'
        f"<ul>{items}</ul></div>"
    )
