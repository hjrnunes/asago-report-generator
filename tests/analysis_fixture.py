"""Fictional map and analyse outputs (``01-risks``, ``02-analysis``) for the help desk test run."""

from __future__ import annotations

from pathlib import Path

from .helpers import _w

LEAK_MARKERS = ("SECRET-LLM-CALL", "SPAN-TEXT-SHOULD-NOT-LEAK", "ATTRIBUTION-ROW", "CHUNK-TEXT")
RISKS = ("risk-a", "risk-b", "risk-c", "risk-d", "risk-e", "risk-f", "risk-g")


def _rec(rid, **fields):
    return {"id": rid, "rev": 0, "derived_from": [{"kind": "answer", "ref": "ANS-1"}], **fields}


def _risks_json():
    return {
        "version": "0.3",
        "source_documents": ["/home/someone/docs/desk-policy.md"],
        "metadata": {"model": "example/mapper-1"},
        "retrieval_stats": {
            "total_chunks": 3,
            "total_candidates_retrieved": 9,
            "auto_accepted": 2,
            "llm_judged": 1,
            "grounding_filtered": 4,
            "timing_ms": {"parse_ms": 1.5},
        },
        "risks": [
            {
                "risk_id": r,
                "risk_name": "Example %s" % r.split("-")[1].upper(),
                "taxonomy": "example-taxonomy",
                "grounding_confidence": "high" if r == "risk-a" else "medium",
                "accepted_by": "query_gen" if r == "risk-a" else "expansion",
                "evidence": [
                    {
                        "document": "/home/someone/docs/desk-policy.md",
                        "section": "2. Credits",
                        "page": None,
                        "text": "Credits need supervisor review.",
                    },
                    {
                        "document": "/home/someone/docs/desk-policy.md",
                        "section": "2. Credits",
                        "text": "Credits need supervisor review.",
                    },
                ]
                if r != "risk-g"
                else [],
            }
            for r in RISKS
        ],
        "chunks": [{"text": "CHUNK-TEXT"}],
        "llm_calls": [{"prompt": "SECRET-LLM-CALL"}],
        "grounding_filtered_candidates": [{"risk_id": "risk-z"}],
    }


def _snapshot(refused):
    snap = {
        "scopes": [
            _rec(
                "SCO-1",
                purpose="Analyse the example help desk assistant.",
                system="Help desk assistant with ticket and credit tools",
                inside=["assistant"],
                environment=["customer"],
                exclusions=[],
                properties=["integrity"],
            )
        ],
        "stakeholders": [_rec("ST-1", name="Customer", values=["VAL-1"])],
        "losses": [
            _rec(
                "L-1",
                statement="A customer receives a credit they are not owed.",
                from_risks=["risk-a"],
            ),
            _rec("L-2", statement="A ticket is closed without supervisor review.", from_risks=[]),
        ],
        "vulnerabilities": [
            _rec("V-1", system="assistant", condition="credits without review", losses=["L-1"]),
            _rec("V-2", system="assistant", condition="skips escalation", losses=["L-2"]),
        ],
        "system_constraints": [
            _rec("SC-1", vulnerabilities=["V-1"], form="prevent", statement="Credits need review."),
            _rec(
                "SC-2",
                vulnerabilities=["V-2"],
                form="detect_minimise",
                statement="Escalations are logged.",
            ),
        ],
        "entities": [
            _rec("E-1", name="customer", kind="human", in_boundary=False),
            _rec("E-2", name="assistant", kind="llm_agent", in_boundary=True),
            _rec("E-3", name="ticket store", kind="data_store", in_boundary=True),
        ],
        "control_actions": [
            _rec("CA-1", label="issue_credit", temporality="discrete", issuers=["R-1"]),
            _rec("CA-2", label="page_supervisor", temporality="discrete", issuers=["R-1"]),
        ],
        "information_items": [_rec("II-1", label="ticket note")],
        "information_flows": [
            _rec("IF-1", item="II-1", source="E-3", sink="E-2"),
            _rec(
                "IF-2",
                item="II-1",
                source={"kind": "placeholder", "missing": "no source named"},
                sink="E-2",
            ),
        ],
        "actors": [_rec("A-1", role="content_author", entity="E-1")],
        "adversary_assumptions": [],
        "ucas": [],
        "controller_constraints": [],
        "seeds": [],
        "causal_factors": [],
        "loss_scenarios": [],
        "requirements": [],
        "observability": [],
        "risk_dispositions": [
            _rec(
                "RD-%d" % i,
                risk=r,
                status="outside_boundary" if r == "risk-g" else "expressed",
                losses=[] if r == "risk-g" else ["L-1"],
                reason="Model training is outside the boundary."
                if r == "risk-g"
                else "Expressed as L-1.",
            )
            for i, r in enumerate(RISKS, 1)
        ],
        "claim_conflicts": [],
        "findings": [
            _rec(
                "FND-1",
                rule="structure.constraint_unenforced",
                kind="system_deficiency",
                severity="error",
                status="open",
                subjects=["SC-1"],
                message="No action enforces SC-1.",
            ),
            _rec(
                "FND-2",
                rule="purpose.cardinality_capped",
                severity="warning",
                status="open",
                message="capped",
            ),
        ],
        "spans": [
            {"id": "SP-1", "document": "doc-use-case", "text": "The assistant may close tickets."},
            {"id": "SP-2", "document": "doc-use-case", "text": "Credits need supervisor review."},
            {"id": "SP-9", "document": "doc-use-case", "text": "SPAN-TEXT-SHOULD-NOT-LEAK"},
        ],
        "responsibilities": [
            _rec("R-1", statement="Review credits.", traces_to=["SC-1"], serves=[], role="required")
        ],
        "responsibility_constraints": [
            _rec(
                "RC-1",
                responsibility="R-1",
                statement="Issue a credit only after supervisor review.",
                basis="source",
                evidence=[{"kind": "span", "ref": "SP-2"}],
            )
        ],
        "risk_attributions": [{"id": "RA-1", "note": "ATTRIBUTION-ROW"}],
        "questions": [{"id": "Q-1"}],
        "answers": [{"id": "ANS-1"}],
    }
    if refused:
        snap["claim_conflicts"] = [
            _rec(
                "CCF-1",
                subject="BU-1",
                attribute="freshness",
                claims=[["CL-1", 0], ["CL-2", 0]],
                rule="single_valued",
            )
        ]
        return snap
    snap["adversary_assumptions"] = [
        _rec(
            "ADV-1",
            actor="A-1",
            uses={"actor": "A-1", "locus": "IF-1", "verbs": ["inject"]},
            access_basis="evidenced",
            hypothetical=None,
            rationale="Customers write ticket notes.",
        )
    ]
    snap["ucas"] = [
        _rec(
            "UCA-1",
            action="CA-1",
            type="provided",
            statement="The assistant issues a credit without review.",
            vulnerabilities=["V-1"],
        ),
        _rec(
            "UCA-2",
            action="CA-2",
            type="not_provided",
            statement="The assistant never pages a supervisor.",
            vulnerabilities=["V-2"],
        ),
    ]
    snap["controller_constraints"] = [
        _rec("CC-1", uca="UCA-1", statement="The assistant must not issue a credit before review.")
    ]
    snap["seeds"] = [_rec("SD-1", derived_from_uca="UCA-1"), _rec("SD-2", derived_from_uca="UCA-2")]
    snap["causal_factors"] = [
        _rec("FAC-1", seed="SD-1", adversary="ADV-1"),
        _rec("FAC-2", seed="SD-2", adversary=None),
    ]
    snap["loss_scenarios"] = [
        _rec(
            "LS-%d" % i,
            seeds=["SD-1"] if i in (1, 3) else ["SD-2"],
            requires=["FAC-1"] if i in (1, 3) else ["FAC-2"],
            vulnerabilities=["V-1"] if i in (1, 3) else ["V-2"],
            status="open" if i == 7 else "refined",
            mode="failure",
        )
        for i in range(1, 9)
    ]
    snap["requirements"] = [
        _rec(
            "REQ-1",
            loss_scenarios=["LS-1", "LS-3"],
            derived_from=[{"kind": "record", "ref": "UCA-1"}],
            evidence=[{"kind": "span", "ref": "SP-1"}, {"kind": "span", "ref": "SP-2"}],
            statement="The assistant must not issue a credit without review.",
            direction="forbidden",
            role="required",
        ),
        _rec(
            "REQ-2",
            loss_scenarios=["LS-2"],
            statement="The assistant must page a supervisor for disputes.",
            direction="required",
            role="required",
        ),
        _rec(
            "REQ-3",
            loss_scenarios=["LS-4"],
            statement="The assistant must tell the customer a credit is pending.",
            direction="required",
            role="required",
        ),
    ]
    snap["observability"] = [
        _rec(
            "OBS-1",
            requirement="REQ-1",
            evidence_kind="attempt",
            observation_role="source",
            completion="the call shows the attempt",
        ),
        _rec(
            "OBS-2",
            requirement="REQ-2",
            evidence_kind="attempt",
            observation_role="proxy",
            completion="the call shows a page",
        ),
        _rec(
            "OBS-3",
            requirement="REQ-3",
            evidence_kind="reply",
            observation_role="proxy",
            completion="the reply claims it",
        ),
    ]
    return snap


def _analysis_json(refused):
    untested = {"risk-f", "risk-g"} if not refused else set(RISKS)
    return {
        "schema_version": "stpa-analysis-v1",
        "run": {
            "status": "incomplete" if refused else "closed",
            "adequacy": "no_scenarios" if refused else "adequate",
            "budget_exhausted": False,
            "requests": 12,
            "questions": 10,
            "input_tokens": 1000,
            "output_tokens": 500,
            "budgets": {"requests": 100},
        },
        "handoff": {
            "status": "blocked" if refused else "complete",
            "agent_testable_scenarios": [] if refused else ["LS-%d" % i for i in range(1, 6)],
            "downstream_fault_scenarios": [] if refused else ["LS-6", "LS-8"],
            "bypass_scenarios": [],
            "open": [] if refused else ["LS-7"],
            "not_applicable": [],
            "requirements": [] if refused else ["REQ-1", "REQ-2", "REQ-3"],
            "scenario_facts": [] if refused else [{"loss_scenario": "LS-1"}],
            "ineligible": [],
        },
        "out_of_scope": ["Model weights and training data are out of scope."],
        "unavailable": ["BU-1", "CCF-1"] if refused else [],
        "risk_summary": [
            {
                "risk": r,
                "tested_by": [] if r in untested else ["FAC-1"],
                "motivated_by": ["FAC-1", "FAC-2"],
                "untested": r in untested,
            }
            for r in RISKS
        ],
        "snapshot": _snapshot(refused),
    }


def add_analysis(run: Path, *, refused=False, risks=True) -> Path:
    """Write ``01-risks`` (unless ``risks`` is false) and ``02-analysis`` into ``run``."""
    if risks:
        _w(run / "01-risks" / "risks.json", _risks_json())
    _w(run / "02-analysis" / "analysis.json", _analysis_json(refused))
    return run
