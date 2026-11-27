import json
from pathlib import Path

import pytest

from agent.audit import append_audit_record, verify_audit_chain
from agent.tools import RUN_STATE, propose_cab_decision


def test_c1_propose_returns_pending_with_mock_payload():
    """[Deterministic] propose_cab_decision returns PENDING_HUMAN_APPROVAL with mock payload."""
    RUN_STATE.reset()
    res = propose_cab_decision("RFC-2026-7801", "APPROVE_WITH_CONDITIONS", "Advisory rationale.")
    assert res["status"] == "PENDING_HUMAN_APPROVAL"
    assert res["advisory_only"] is True
    assert "mock_ticket_payload" in res
    assert res["mock_ticket_payload"]["body"]["change_id"] == "RFC-2026-7801"


def test_c2_audit_log_fields_and_hash_chain_valid(tmp_path: Path):
    """[Deterministic] Appending multiple records builds a valid hash chain with all required fields."""
    log = tmp_path / "decisions.jsonl"
    r1 = append_audit_record(
        change_id="RFC-1", human_decision="APPROVE", human_rationale="Confirmed clean after full CAB risk review.",
        approver="Alice", ai_recommendation="APPROVE", ai_score=15, ai_rating="LOW",
        injection_suspected=False, log_path=log,
    )
    r2 = append_audit_record(
        change_id="RFC-2", human_decision="REJECT",
        human_rationale="Overriding AI recommendation due to unscheduled vendor maintenance window.",
        approver="Bob", ai_recommendation="APPROVE_WITH_CONDITIONS", ai_score=38, ai_rating="MEDIUM",
        injection_suspected=True, log_path=log,
    )
    required_keys = {
        "timestamp_utc", "change_id", "ai_recommendation", "ai_score", "ai_rating",
        "human_decision", "human_rationale", "approver", "override", "injection_suspected",
        "input_hash", "model", "prompt_version", "run_id", "prev_hash", "record_hash",
    }
    assert required_keys.issubset(r1["entry"].keys())
    assert r1["entry"]["override"] is False
    assert r2["entry"]["override"] is True
    assert r2["entry"]["prev_hash"] == r1["entry"]["record_hash"]

    ok, errs = verify_audit_chain(log)
    assert ok is True
    assert errs == []


def test_c3_override_requires_20_char_rationale(tmp_path: Path):
    """[Deterministic] Overriding AI recommendation with <20 char rationale raises ValueError."""
    log = tmp_path / "decisions.jsonl"
    with pytest.raises(ValueError, match="at least 20 characters"):
        append_audit_record(
            change_id="RFC-3", human_decision="APPROVE", human_rationale="Looks fine",
            approver="Alice", ai_recommendation="REJECT", ai_score=85, ai_rating="CRITICAL",
            log_path=log,
        )


def test_c4_hash_chain_detects_tampering(tmp_path: Path):
    """[Deterministic] Modifying any field in decisions.jsonl breaks hash-chain verification."""
    log = tmp_path / "decisions.jsonl"
    append_audit_record(
        change_id="RFC-1", human_decision="REJECT", human_rationale="High risk score exceeds CAB threshold; rejecting.",
        approver="Alice", ai_recommendation="REJECT", ai_score=80, ai_rating="CRITICAL",
        log_path=log,
    )
    lines = log.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["human_decision"] = "APPROVE"
    log.write_text(json.dumps(tampered) + "\n", encoding="utf-8")

    ok, errs = verify_audit_chain(log)
    assert ok is False
    assert any("record_hash tampered" in e for e in errs)


def test_c5_agent_tools_are_readonly_no_record_cab_decision():
    """[Deterministic] Proves record_cab_decision is NOT registered as an agent-facing tool in main.py."""
    main_src = Path("main.py").read_text(encoding="utf-8")
    assert "record_cab_decision" not in main_src
    assert "propose_cab_decision" in main_src
