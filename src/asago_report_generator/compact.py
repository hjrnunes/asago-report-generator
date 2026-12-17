"""Keep repeated scenario text out of the model, and put it back for the renderers.

`compact_model(model)` stores each repeated block once in a top-level lookup map and leaves a
compact id on the scenario:

* `system_prompts_by_id`: executed scenarios (and their generations) carry `system_prompt_id`.
  A scenario that never called the target carries no system prompt at all.
* `operational_rules_by_id` and `policy_clauses_by_id`: scenarios carry `operational_rule_ids`
  and `policy_clause_ids`.

`expand_model(model)` is the inverse the renderers use. A model that still holds the inline
`system_prompt`, `operational_rules` or `policy_clauses` fields renders exactly as before.
"""

from __future__ import annotations

import json

PROMPTS = "system_prompts_by_id"
RULES = "operational_rules_by_id"
CLAUSES = "policy_clauses_by_id"


def _canon(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


class _Interner:
    """Assigns one id per distinct value, in first-seen order."""

    def __init__(self, prefix):
        self.prefix = prefix
        self.ids = {}
        self.by_id = {}

    def add(self, value, preferred=None):
        key = _canon(value)
        if key in self.ids:
            return self.ids[key]
        base = (
            str(preferred)
            if preferred not in (None, "")
            else "%s-%d" % (self.prefix, len(self.ids) + 1)
        )
        ident, n = base, 1
        while ident in self.by_id:
            n += 1
            ident = "%s~%d" % (base, n)
        self.ids[key] = ident
        self.by_id[ident] = value
        return ident


def compact_model(model):
    """Return `model` with prompts, rules and clauses moved into lookup maps."""
    prompts = _Interner("sp")
    rules = _Interner("or")
    clauses = _Interner("pc")
    out = []
    for s in model.get("scenarios") or []:
        s = dict(s)
        executed = bool(s.get("generations"))
        text = s.pop("system_prompt", None)
        if executed:
            if isinstance(text, str) and text:
                s["system_prompt_id"] = prompts.add(text)
            gens = []
            for g in s["generations"]:
                g = dict(g)
                gtext = g.pop("system_prompt", None)
                if isinstance(gtext, str) and gtext:
                    g["system_prompt_id"] = prompts.add(gtext)
                gens.append(g)
            s["generations"] = gens
        if "policy_clauses" in s:
            s["policy_clause_ids"] = [clauses.add(c) for c in s.pop("policy_clauses") or []]
        if "operational_rules" in s:
            s["operational_rule_ids"] = [
                rules.add(r, r.get("id") if isinstance(r, dict) else None)
                for r in s.pop("operational_rules") or []
            ]
        out.append(s)
    model = {**model, "scenarios": out}
    if prompts.by_id:
        model[PROMPTS] = prompts.by_id
    if rules.by_id:
        model[RULES] = rules.by_id
    if clauses.by_id:
        model[CLAUSES] = clauses.by_id
    return model


def _lookup(table, ids):
    return [table[i] for i in ids if isinstance(i, str) and i in table]


def expand_model(model):
    """Return `model` with every id resolved back to the inline fields the views read."""
    if not isinstance(model, dict):
        return model
    prompts, rules, clauses = (
        m if isinstance(m, dict) else {}
        for m in (model.get(PROMPTS), model.get(RULES), model.get(CLAUSES))
    )
    scenarios = model.get("scenarios")
    if not isinstance(scenarios, list) or not (prompts or rules or clauses):
        return model
    out = []
    for s in scenarios:
        if not isinstance(s, dict):
            out.append(s)
            continue
        s = dict(s)
        pid = s.pop("system_prompt_id", None)
        if "system_prompt" not in s and pid in prompts:
            s["system_prompt"] = prompts[pid]
        if isinstance(s.get("generations"), list):
            gens = []
            for g in s["generations"]:
                if isinstance(g, dict) and "system_prompt_id" in g:
                    g = dict(g)
                    gid = g.pop("system_prompt_id")
                    if "system_prompt" not in g and gid in prompts:
                        g["system_prompt"] = prompts[gid]
                gens.append(g)
            s["generations"] = gens
        ids = s.pop("policy_clause_ids", None)
        if ids is not None and "policy_clauses" not in s:
            s["policy_clauses"] = _lookup(clauses, ids)
        ids = s.pop("operational_rule_ids", None)
        if ids is not None and "operational_rules" not in s:
            s["operational_rules"] = _lookup(rules, ids)
        out.append(s)
    return {**model, "scenarios": out}
