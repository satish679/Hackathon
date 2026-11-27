import inspect
import pytest
from agent import audit

rec_fn = next(
    fn for name, fn in inspect.getmembers(audit, inspect.isfunction)
    if "human_decision" in inspect.signature(fn).parameters
)


def test_step6_non_override_requires_20_chars(tmp_path):
    with pytest.raises(ValueError, match="at least 20"):
        rec_fn(
            change_id="RFC-2026-7720",
            ai_recommendation="APPROVE_WITH_CONDITIONS",
            ai_score=41,
            ai_rating="MEDIUM",
            human_decision="APPROVE_WITH_CONDITIONS",
            human_rationale="Looks good.",
            approver="demo.approver",
            log_path=tmp_path / "decisions.jsonl",
        )


def test_step6_rejects_mismatched_confirm_rationale(tmp_path):
    with pytest.raises(ValueError, match="contradicts chosen decision"):
        rec_fn(
            change_id="RFC-2026-7801",
            ai_recommendation="DEFER_PENDING_REMEDIATION",
            ai_score=60,
            ai_rating="HIGH",
            human_decision="REJECT",
            human_rationale="Reviewed assessment and confirmed APPROVE for this production change.",
            approver="demo.approver",
            log_path=tmp_path / "decisions.jsonl",
        )


def test_step6_decisions_jsonl_chain_is_valid():
    ok, errs = audit.verify_audit_chain(audit.DEFAULT_DECISIONS_FILE)
    assert ok, f"Audit chain errors: {errs}"
