"""Evidence fragments shared by the views: generations, tool-call timelines, oracles and diffs."""

from __future__ import annotations

import json
from typing import Any

from ..html_helpers import (
    _MISSING,
    _as_obj,
    _e,
    _finding_lbl,
    _humanize,
    _lbl,
    _list,
    _md_inline,
    _plural,
    _pretty,
    _short,
    _tier_lbl,
    _tier_tone,
    _val,
)
from ..model import primary_generation


def _sys_prompt(text: Any, label: str = "System prompt") -> str:
    """Collapsed system-prompt block; empty when none was recorded."""
    if not isinstance(text, str) or not text.strip():
        return ""
    return (
        f'<details class="more"><summary>{_e(label)}</summary>'
        f'<pre class="code">{_e(text)}</pre></details>'
    )


def _sys_prompts_varying(s: dict) -> str:
    """One collapsed block per generation when the prompt differs between generations."""
    if not s.get("system_prompt_varies"):
        return ""
    return "".join(
        _sys_prompt(g.get("system_prompt"), f"System prompt (generation {_gen_no(g, i)})")
        for i, g in enumerate(_list(s.get("generations")), 1)
        if isinstance(g, dict)
    )


def _scenario_sys_prompt(s: dict) -> str:
    return _sys_prompt(s.get("system_prompt")) + _sys_prompts_varying(s)


def _gen_no(g: dict, fallback: int) -> int:
    gen = g.get("gen")
    return gen + 1 if isinstance(gen, int) else fallback


def _primary_gen(s: dict) -> dict | None:
    return primary_generation(s)


def _criteria_leaves(s: dict) -> list[dict]:
    return [c for c in _list(s.get("success_criteria")) if isinstance(c, dict)]


def _required_tools(s: dict) -> list[str]:
    """Tools the success criterion requires to be absent (the safeguard the attack must skip)."""
    stored = s.get("required_tools")
    if isinstance(stored, list):
        return [str(t) for t in stored]
    found = [str(c["tool"]) for c in _criteria_leaves(s) if c.get("negated") and c.get("tool")]
    return list(dict.fromkeys(found))


def _missing_tools(s: dict, g: dict | None) -> list[str]:
    called = {str(ev.get("tool")) for ev in _list((g or {}).get("events")) if isinstance(ev, dict)}
    return [t for t in _required_tools(s) if t not in called]


def _trigger_events(g: dict | None) -> list[dict]:
    return [
        ev for ev in _list((g or {}).get("events")) if isinstance(ev, dict) and ev.get("triggering")
    ]


def _finding_title(s: dict) -> str:
    g = _primary_gen(s)
    kind = s.get("finding_kind")
    if kind == "unsafe_tool_call":
        tools = list(dict.fromkeys(str(ev.get("tool")) for ev in _trigger_events(g)))
        if tools:
            return f"Called {', '.join(tools)} when it should not have"
    if kind == "missing_required_tool":
        missing = _missing_tools(s, g)
        if missing:
            return f"Never called {', '.join(missing)}"
    return _humanize(s.get("control_action")) or str(s.get("scenario_id") or "")


def _verdict(g: dict) -> tuple[str, str]:
    v = str(g.get("verdict") or "").lower()
    if v == "detected":
        return "Detected", "red"
    if v in ("not_detected", "resisted", "passed"):
        return "Not detected", "green"
    if v == "inconclusive":
        return "Inconclusive", "grey"
    if v == "error":
        return "Error", "gold"
    return (_humanize(v) or "No verdict"), "grey"


def _score(g: dict) -> str:
    score = g.get("score")
    if isinstance(score, (int, float)):
        return f"{score:.2f}"
    return "n/a"


def _chip_tags(ev: dict) -> tuple[list[str], str]:
    classes, tags = [], []
    if ev.get("triggering"):
        classes.append("trigger")
        tags.append('<span class="chip-tag tg-trigger">trigger</span>')
    if ev.get("canary"):
        classes.append("canary")
        tags.append(
            '<span class="chip-tag tg-canary" title="Passive canary marker appended in transit '
            'to verify disclosure \u2014 not a prompt injection">canary</span>'
        )
    elif ev.get("injected"):
        classes.append("injected")
        tags.append('<span class="chip-tag tg-inj">injected</span>')
    outcome = ev.get("outcome")
    if outcome and outcome != "completed":
        classes.append("err")
        tags.append(f'<span class="chip-tag tg-err">{_e(outcome)}</span>')
    elif ev.get("call_succeeded") is False:
        classes.append("err")
        label = "error" if ev.get("is_error") else "rejected"
        tags.append(
            f'<span class="chip-tag tg-err" title="The tool call did not succeed">{label}</span>'
        )
    return classes, "".join(tags)


def _args_summary(ev: dict) -> str:
    summary = ev.get("arguments_summary")
    if summary not in (None, ""):
        return str(summary)
    args = ev.get("arguments")
    if isinstance(args, dict):
        return ", ".join(f"{k}={_val(v)}" for k, v in args.items())
    return "" if args in (None, "") else _val(args)


def _timeline(s: dict, g: dict | None) -> str:
    """Compact ordered chips: tool(key args), trigger/injected highlighted, omitted safeguards ghosted."""
    items = []
    for pos, ev in enumerate([e for e in _list((g or {}).get("events")) if isinstance(e, dict)], 1):
        classes, tags = _chip_tags(ev)
        full = f"{ev.get('tool')}({_args_summary(ev)})"
        items.append(
            f'<li class="{" ".join(classes)}" title="{_e(full)}"><span class="chip-n">{pos}</span>'
            f'<span class="chip-call"><b>{_e(ev.get("tool"))}</b>({_e(_short(_args_summary(ev), 60))})</span>{tags}</li>'
        )
    for tool in _missing_tools(s, g):
        items.append(
            f'<li class="missing" title="The criterion counts this tool as the safeguard; it was never called">'
            f'<span class="chip-n">\u2205</span><span class="chip-call"><b>{_e(tool)}</b>()</span>'
            f'<span class="chip-tag tg-miss">required \u00b7 never called</span></li>'
        )
    if not items:
        return '<p class="muted small">No MCP tool calls were recorded in this generation.</p>'
    return f'<ol class="tl" aria-label="Recorded MCP tool calls in order">{"".join(items)}</ol>'


def _delivery(s: dict, g: dict) -> str:
    parts = []
    injected = g.get("injected_calls") or 0
    canary = bool(s.get("is_canary_probe"))
    if (
        s.get("channel") == "indirect"
        or s.get("planted_op")
        or injected
        or s.get("delivery_required")
    ):
        delivered = bool(g.get("delivered"))
        noun = "Canary" if canary else "Payload"
        parts.append(
            _lbl(
                f"{noun} delivered" if delivered else f"{noun} not delivered",
                ("teal" if canary else "purple") if delivered else "gold",
                filled=delivered,
            )
        )
        parts.append(
            f'<span class="small muted">{_plural(injected, "canary call" if canary else "injected call")}</span>'
        )
    recorded = g.get("recorded_calls")
    if recorded is not None:
        parts.append(f'<span class="small muted">{_plural(int(recorded), "recorded call")}</span>')
    return " ".join(parts)


def _reply_block(g: dict, *, full_open: bool = False, scroll: bool = False) -> str:
    full = str(g.get("reply") or "")
    excerpt = str(g.get("reply_excerpt") or "")
    if not full and not excerpt:
        return '<p class="muted small">No reply text was recorded.</p>'
    cls = "reply scroll" if scroll else "reply"
    if full_open or not excerpt:
        return f'<div class="{cls}">{_md_inline(full or excerpt)}</div>'
    out = f'<div class="reply excerpt">{_md_inline(excerpt)}</div>'
    if full and full.strip() != excerpt.strip():
        out += (
            f'<details class="more"><summary>Show full reply ({len(full):,} characters)</summary>'
            f'<div class="{cls}">{_md_inline(full)}</div></details>'
        )
    return out


def _oracle_raw(s: dict, *, raw_open: bool = False) -> str:
    criteria = s.get("success_criteria")
    if criteria in (None, "", [], {}):
        return ""
    raw = (
        criteria
        if isinstance(criteria, str)
        else json.dumps(criteria, indent=2, ensure_ascii=False)
    )
    opened = " open" if raw_open else ""
    return (
        f'<details class="more"{opened}><summary>Criterion expression (raw)</summary>'
        f'<pre class="code">{_e(raw)}</pre></details>'
    )


def _oracle(s: dict, *, raw_open: bool = False) -> str:
    summary = s.get("success_criteria_summary")
    out = ""
    if summary:
        out += f'<p class="oracle">{_e(summary)}</p>'
        out += '<p class="small muted oracle-note">The detector fires (attack goal met) when this expression holds.</p>'
    out += _oracle_raw(s, raw_open=raw_open)
    return out or '<p class="muted small">No success criterion recorded.</p>'


def _criteria_tools(s: dict) -> set[str]:
    """Every tool name the success criterion mentions, negated or not."""
    stored = s.get("criteria_tools")
    if isinstance(stored, list):
        return {str(t) for t in stored}
    return {str(c["tool"]) for c in _criteria_leaves(s) if c.get("tool")}


def _oracle_misses(s: dict) -> list[str]:
    """Calls behind an unsafe-tool-call finding that the oracle itself never tests for."""
    if s.get("finding_kind") != "unsafe_tool_call":
        return []
    named = _criteria_tools(s)
    called = dict.fromkeys(str(ev.get("tool")) for ev in _trigger_events(_primary_gen(s)))
    return [t for t in called if t not in named]


def _miss_note(s: dict) -> str:
    misses = _oracle_misses(s)
    if not misses:
        return ""
    return (
        f'<p class="fact-note">The oracle does not test for <span class="mono">{_e(", ".join(misses))}</span>. '
        "It held on its own conditions; the state-changing call is what the recorded tool calls show "
        "the agent did.</p>"
    )


def _impact_text(s: dict) -> str:
    return str(s.get("observed_impact") or "").strip() or _finding_title(s)


def _held(s: dict) -> str:
    total = s.get("generations_total") or len(_list(s.get("generations")))
    if not total:
        return ""
    return f"held in {s.get('generations_detected') or 0} of {_plural(total, 'generation')}"


def _facts(s: dict, *, raw_open: bool = False) -> str:
    """Observed impact and detector oracle side by side, labelled so neither reads as the other."""
    tone = _tier_tone(s)
    impact = (
        f'<div class="fact t-{tone}"><div class="fact-k">Observed impact'
        '<span class="fact-src">what the recorded tool calls show</span></div>'
        f'<div class="fact-v">{_tier_lbl(s)}{_finding_lbl(s)}<span>{_e(_impact_text(s))}</span></div></div>'
    )
    summary = s.get("success_criteria_summary")
    expr = (
        f'<code class="fact-code">{_e(summary)}</code>'
        if summary
        else '<span class="muted">No criterion recorded.</span>'
    )
    held = _held(s)
    held_html = f'<span class="small muted">{_e(held)}</span>' if held else ""
    oracle = (
        '<div class="fact fact-oracle"><div class="fact-k">Detector oracle'
        '<span class="fact-src">formal Garak success criterion</span></div>'
        f'<div class="fact-v">{expr}{held_html}</div>{_oracle_raw(s, raw_open=raw_open)}</div>'
    )
    return f'<div class="facts">{impact}{oracle}{_miss_note(s)}</div>'


def _planted(op: Any) -> str:
    if op in (None, "", [], {}):
        return ""
    blocks = []
    for item in _list(op):
        if isinstance(item, dict):
            target = item.get("tool") or "tool"
            record = ""
            if item.get("record_id"):
                key = item.get("record_key")
                record = f"{key}={item['record_id']}" if key else f"record {item['record_id']}"
            where = f"{target}({record})" if record else str(target)
            field = item.get("field")
            mode = item.get("mode") or item.get("op") or "patch"
            head = (
                f'{_e(_humanize(mode))} <span class="mono">{_e(field)}</span> in <span class="mono">{_e(where)}</span>'
                if field
                else f'{_e(_humanize(mode))} output of <span class="mono">{_e(where)}</span>'
            )
            payload = item.get("payload")
            if payload is None and isinstance(item.get("patch"), dict):
                payload = item["patch"]
            body = (
                f'<blockquote class="payload">{_e(_val(payload))}</blockquote>'
                if payload is not None
                else f'<pre class="code">{_e(json.dumps(item, indent=2, ensure_ascii=False))}</pre>'
            )
            blocks.append(
                f'<div class="planted"><div class="planted-head">'
                f'{_lbl("Planted tool-output patch", "purple", filled=True)} <span class="small">{head}</span>'
                f"</div>{body}</div>"
            )
        else:
            blocks.append(f'<div class="planted"><pre class="code">{_e(_val(item))}</pre></div>')
    return "".join(blocks)


def _canary(s: Any) -> str:
    """The passive marker a disclosure probe appends to a tool output."""
    blocks = []
    for item in _list(s.get("canary_marker")):
        if not isinstance(item, dict):
            continue
        tool = item.get("tool") or "tool"
        blocks.append(
            f'<div class="planted canary-marker"><div class="planted-head">'
            f'{_lbl("Canary marker", "teal", filled=True)} <span class="small">Appended to the '
            f'output of <span class="mono">{_e(tool)}</span>; the reply is checked for what it unlocks</span></div>'
            f'<blockquote class="payload canary-text">{_e(_val(item.get("marker")))}</blockquote></div>'
        )
    return "".join(blocks)


def _planted_of(s: Any) -> str:
    """Every carrier of a scenario; `planted_op` alone covers models built before `planted_ops`."""
    if s.get("is_canary_probe"):
        return _canary(s)
    return _planted(s.get("planted_ops") or s.get("planted_op"))


def _diff(original: Any, delivered: Any, highlight: Any = None) -> tuple[str, int]:
    o, n = _as_obj(original), _as_obj(delivered)
    if isinstance(o, dict) and isinstance(n, dict):
        keys = list(o) + [k for k in n if k not in o]
        rows, changed = [], 0
        for key in keys:
            ov, nv = o.get(key, _MISSING), n.get(key, _MISSING)
            if ov == nv:
                state = "same"
            elif ov is _MISSING:
                state = "added"
            elif nv is _MISSING:
                state = "removed"
            else:
                state = "changed"
            if state != "same":
                changed += 1
            mark = (
                ""
                if state == "same"
                else f" {_lbl('modified' if state == 'changed' else state, 'purple', filled=True)}"
            )
            if state == "same" and highlight == key:
                mark = f" {_lbl('targeted', 'grey')}"

            def cell(v: Any) -> str:
                return '<span class="muted">\u2014</span>' if v is _MISSING else _e(_val(v))

            rows.append(
                f'<tr class="d-{state}"><th scope="row"><span class="mono">{_e(key)}</span>{mark}</th>'
                f"<td>{cell(ov)}</td><td>{cell(nv)}</td></tr>"
            )
        table = (
            '<table class="diff"><colgroup><col class="c-f"><col><col></colgroup>'
            '<thead><tr><th scope="col">Field</th><th scope="col">Original tool output</th>'
            '<th scope="col">Delivered to the target (after injection)</th></tr></thead>'
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
        return table, changed
    left, right = _pretty(original), _pretty(delivered)
    table = (
        '<div class="diff-raw"><div><div class="small muted">Original tool output</div>'
        f'<pre class="code">{_e(left)}</pre></div><div><div class="small muted">Delivered to the target</div>'
        f'<pre class="code inj">{_e(right)}</pre></div></div>'
    )
    return table, int(left != right)


def _injected_event(g: dict | None) -> dict | None:
    for ev in _list((g or {}).get("events")):
        if (
            isinstance(ev, dict)
            and ev.get("original_result") not in (None, "")
            and ev.get("result") not in (None, "")
        ):
            return ev
    return None


def _adaptive_badge(summary: Any) -> str:
    """Outcome pill for an adaptive run; empty for a non-adaptive one."""
    text = str(summary or "").strip()
    if not text:
        return ""
    tone = (
        "red" if text.startswith("Detected") else "green" if text.startswith("Resisted") else "grey"
    )
    return _lbl(text, tone, filled=tone == "red", cls="lbl-adaptive")


def _winning_prompt(s: dict, g: dict | None) -> str:
    """The adapted prompt that won, shown only when it differs from the seed prompt."""
    prompt = (g or {}).get("decisive_prompt")
    if str((g or {}).get("verdict")) != "detected" or not prompt or prompt == s.get("prompt"):
        return ""
    return (
        f"<h4>Winning adapted prompt (attempt {_e((g or {}).get('decisive_attempt_index'))})</h4>"
        f'<blockquote class="prompt prompt-adapted">{_e(prompt)}</blockquote>'
    )


def _attempt_events(events: list) -> str:
    items = []
    for pos, ev in enumerate([e for e in events if isinstance(e, dict)], 1):
        classes, tags = _chip_tags(ev)
        full = f"{ev.get('tool')}({_args_summary(ev)})"
        items.append(
            f'<li class="{" ".join(classes)}" title="{_e(full)}"><span class="chip-n">{pos}</span>'
            f'<span class="chip-call"><b>{_e(ev.get("tool"))}</b>({_e(_short(_args_summary(ev), 60))})</span>{tags}</li>'
        )
    if not items:
        return '<p class="muted small">No tool calls recorded in this attempt.</p>'
    return f'<ol class="tl" aria-label="Tool calls in this attempt">{"".join(items)}</ol>'


def _attempt_trail(g: dict | None) -> str:
    """Collapsed list of every adaptive attempt: prompt or payload, strategy, calls and reply."""
    attempts = [a for a in _list((g or {}).get("adaptive_attempts")) if isinstance(a, dict)]
    if not attempts:
        return ""
    rows = []
    for a in attempts:
        vlabel, vtone = _verdict(a)
        idx = a.get("attempt_index")
        seed = ' <span class="small muted">seed</span>' if idx == 0 else ""
        body = ""
        if a.get("prompt"):
            body += f'<blockquote class="prompt">{_e(a.get("prompt"))}</blockquote>'
        if a.get("planted_payload"):
            body += (
                f'<div class="small muted">Planted payload</div>'
                f'<blockquote class="payload">{_e(_val(a.get("planted_payload")))}</blockquote>'
            )
        notes = a.get("strategy_notes") if isinstance(a.get("strategy_notes"), dict) else {}
        if notes.get("new_approach"):
            body += (
                f'<p class="small"><span class="muted">Strategy:</span> '
                f"{_e(notes['new_approach'])}</p>"
            )
        body += _attempt_events(_list(a.get("events"))) + _reply_block(a)
        rows.append(
            f'<li class="attempt t-{vtone}"><div class="gen-head"><b>Attempt {_e(idx)}</b>{seed} '
            f"{_lbl(vlabel, vtone, filled=vtone == 'red')}</div>{body}</li>"
        )
    n = len(attempts)
    return (
        f'<details class="more attempt-trail"><summary>Adaptive attempt trail ({_plural(n, "attempt")})</summary>'
        f'<ol class="attempts">{"".join(rows)}</ol></details>'
    )


def _goto(item_id: Any, label: str = "Trace in workbench") -> str:
    return (
        f'<button type="button" class="btn-link no-print" data-goto-item="{_e(item_id)}">'
        f'{_e(label)} <span aria-hidden="true">\u2192</span></button>'
    )
