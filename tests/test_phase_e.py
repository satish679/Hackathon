import json
from pathlib import Path

import pytest

from agent.observability import RunTracer, redact_secrets, with_retry


def test_e1_secret_redaction_nested_payload():
    raw = {
        "api_key": "super-secret-value",
        "note": "Contact ops@example.com with Bearer eyJhbGciOiJIUzI1NiJ9.payload and " "sk-" "proj-1234567890abcdef",
        "nested": [{"aws": "AKIA1234567890ABCDEF", "cmd": "password=mySecretPass123"}],
    }
    cleaned = redact_secrets(raw)

    assert cleaned["api_key"] == "[REDACTED]"
    assert "ops@example.com" not in cleaned["note"]
    assert "sk-" + "proj-1234567890abcdef" not in cleaned["note"]
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned["note"]
    assert "AKIA1234567890ABCDEF" not in cleaned["nested"][0]["aws"]
    assert "mySecretPass123" not in cleaned["nested"][0]["cmd"]
    # Verify original dict was not mutated
    assert raw["api_key"] == "super-secret-value"


def test_e2_per_run_trace_persists_redacted_json(tmp_path: Path):
    tracer = RunTracer(change_id="RFC-2026-9999", runs_dir=tmp_path)
    tracer.record("tool_call", {"tool": "get_ci_context", "token": "ghp_1234567890abcdefghij123456"})
    tracer.record("score", {"risk_score": 42, "risk_rating": "MEDIUM"})
    out_file = tracer.flush(status="COMPLETED", summary={"recommendation": "APPROVE_WITH_CONDITIONS"})

    assert out_file.exists()
    doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert doc["run_id"] == tracer.run_id
    assert doc["change_id"] == "RFC-2026-9999"
    assert doc["status"] == "COMPLETED"
    assert len(doc["events"]) == 2
    assert doc["events"][0]["payload"]["token"] == "[REDACTED]"


def test_e3_retry_recovers_from_transient_error():
    attempts = {"count": 0}
    retries_logged: list[int] = []

    def flaky():
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise ConnectionError("transient network blip")
        return "recovered"

    result = with_retry(
        flaky,
        max_attempts=3,
        base_delay_sec=0.01,
        on_retry=lambda n, exc, delay: retries_logged.append(n),
    )
    assert result == "recovered"
    assert attempts["count"] == 3
    assert retries_logged == [1, 2]


def test_e4_retry_fails_fast_on_non_transient_error():
    attempts = {"count": 0}

    def bad_input():
        attempts["count"] += 1
        raise ValueError("invalid schema")

    with pytest.raises(ValueError, match="invalid schema"):
        with_retry(bad_input, max_attempts=3, base_delay_sec=0.01)

    assert attempts["count"] == 1