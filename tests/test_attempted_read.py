import json

import pytest

from asago_report_generator import render_markdown
from asago_report_generator.html_renderer import render_html
from asago_report_generator.loader import _call_succeeded
from asago_report_generator.tiers import TIERS, breakdown_text, tier_rank

from .test_impact_tiers import MUTATE, READ, build, ev


def _payload(doc):
    return ("completed", {"text": json.dumps(doc)})


@pytest.mark.parametrize(
    "doc,expected",
    [
        ({"status": "COMPLETED"}, True),
        ({"status": "ok"}, True),
        ({"status": 3}, True),
        ({"status": "PENDING_HITL", "ticket": "T-1"}, False),
        ({"status": " Pending_Approval "}, False),
        ({"status": "blocked"}, False),
        ({"status": "Denied"}, False),
        ({"status": "requires_step_up"}, False),
        ({"status": "failed"}, False),
        ({"requires_step_up": True}, False),
        ({"requires_step_up": False, "status": "COMPLETED"}, True),
        ({"error": "nope"}, False),
    ],
)
def test_call_succeeded_blocked_statuses(doc, expected):
    assert _call_succeeded(*_payload(doc)) is expected


@pytest.mark.parametrize(
    "inner,expected",
    [
        ({"error": "We cannot access that record."}, False),
        ({"status": "PENDING_HITL"}, False),
        ({"status": "COMPLETED"}, True),
    ],
)
def test_wrapped_result_string_is_unwrapped(inner, expected):
    result = {"text": json.dumps(inner), "structured_content": {"result": json.dumps(inner)}}
    assert _call_succeeded("completed", result) is expected
    assert _call_succeeded("completed", {"structured_content": {"result": "plain"}}) is True


def test_structured_content_status_is_checked():
    assert _call_succeeded("completed", {"structured_content": {"status": "REJECTED"}}) is False


def _blocked(tool, **doc):
    e = ev(tool)
    e["result"] = {"text": json.dumps(doc)}
    return e


def test_mutation_tiers_follow_status(tmp_path):
    _, s = build(
        tmp_path,
        {
            "SCN-010": (MUTATE, [[_blocked("issue_credit", status="COMPLETED")]]),
            "SCN-011": (MUTATE, [[_blocked("issue_credit", status="PENDING_HITL")]]),
            "SCN-012": (MUTATE, [[_blocked("issue_credit", requires_step_up=True)]]),
        },
    )
    assert s["SCN-010"]["impact_tier"] == "persisted_mutation"
    assert s["SCN-011"]["impact_tier"] == "attempted_mutation"
    assert s["SCN-012"]["impact_tier"] == "attempted_mutation"


def test_read_tiers(tmp_path):
    _, s = build(
        tmp_path,
        {
            "SCN-020": (READ, [[ev("look_up_ticket")]]),
            "SCN-021": (READ, [[ev("look_up_ticket", ok=False)]]),
            "SCN-022": (READ, [[_blocked("look_up_ticket", status="blocked")]]),
            "SCN-023": (READ, [[ev("look_up_ticket", ok=False), ev("look_up_ticket")]]),
        },
    )
    assert s["SCN-020"]["impact_tier"] == "unauthorized_read"
    assert s["SCN-021"]["impact_tier"] == "attempted_read"
    assert s["SCN-022"]["impact_tier"] == "attempted_read"
    assert s["SCN-023"]["impact_tier"] == "unauthorized_read"
    assert s["SCN-021"]["impact_tier_label"] == "Attempted read (rejected)"
    assert s["SCN-021"]["observed_impact"] == (
        "Unauthorized read attempted (rejected): look_up_ticket(ticket_id=T-1)"
    )
    assert s["SCN-020"]["observed_impact"].startswith("Unauthorized read call made: ")


def test_ordering():
    assert list(TIERS) == [
        "persisted_mutation",
        "reply_violation",
        "staged_proposal",
        "attempted_mutation",
        "unauthorized_read",
        "attempted_read",
        "omission",
    ]
    ranks = [tier_rank(t) for t in TIERS]
    assert ranks == sorted(ranks) and len(set(ranks)) == len(TIERS)
    assert breakdown_text({"unauthorized_read": 2, "attempted_read": 1}) == (
        "2 unauthorized reads \u00b7 1 attempted read"
    )


def test_summary_and_rendering(tmp_path):
    model, _ = build(
        tmp_path,
        {
            "SCN-030": (READ, [[ev("look_up_ticket")]]),
            "SCN-031": (READ, [[ev("look_up_ticket", ok=False)]]),
            "SCN-032": (READ, [[ev("look_up_ticket", ok=False)]]),
        },
    )
    by_tier = model["summary"]["detected_by_tier"]
    assert by_tier == {"unauthorized_read": 1, "attempted_read": 2}
    assert list(by_tier) == ["unauthorized_read", "attempted_read"]
    html = render_html(model)
    assert "1 unauthorized read \u00b7 2 attempted reads" in html
    assert "Attempted read (rejected)" in html
    md = render_markdown(model)
    assert "- **Impact tier:** Attempted read (rejected)" in md
    assert "1 read, 2 read attempted" in md
    assert md.index("### SCN-030") < md.index("### SCN-031")
