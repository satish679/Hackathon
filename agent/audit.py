import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DEFAULT_DECISIONS_FILE = DATA_DIR / "decisions.jsonl"
GENESIS_HASH = "0" * 64
PROMPT_VERSION = "v2.0-phase-c"
MIN_OVERRIDE_RATIONALE_LEN = 20


def compute_input_hash(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_record_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "record_hash"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_last_hash(log_path: Path = DEFAULT_DECISIONS_FILE) -> str:
    if not log_path.exists():
        return GENESIS_HASH
    lines = [ln.strip() for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        return GENESIS_HASH
    try:
        return str(json.loads(lines[-1]).get("record_hash") or GENESIS_HASH)
    except json.JSONDecodeError:
        return GENESIS_HASH


def append_audit_record(
    change_id: str,
    human_decision: str,
    human_rationale: str,
    approver: str,
    ai_recommendation: str | None = None,
    ai_score: int | None = None,
    ai_rating: str | None = None,
    injection_suspected: bool = False,
    input_hash: str | None = None,
    model: str | None = None,
    prompt_version: str = PROMPT_VERSION,
    run_id: str | None = None,
    log_path: Path = DEFAULT_DECISIONS_FILE,
) -> dict[str, Any]:
    if not approver or not approver.strip():
        raise ValueError("Human approver name is required to record a CAB decision.")

    ai_rec = ai_recommendation or human_decision
    override = human_decision.strip().upper() != ai_rec.strip().upper()
    rationale_clean = (human_rationale or "").strip()

    if len(rationale_clean) < MIN_OVERRIDE_RATIONALE_LEN:
        raise ValueError(
            f"Human rationale must be at least {MIN_OVERRIDE_RATIONALE_LEN} characters "
            f"for every decision (got {len(rationale_clean)})."
        )

    import re as _re
    _valid_decisions = ("APPROVE_WITH_CONDITIONS", "DEFER_PENDING_REMEDIATION", "APPROVE", "REJECT")
    _chosen = human_decision.strip().upper()
    _m_confirm = _re.search(
        r"\bconfirm(?:ed|ing|s)?\s+(APPROVE_WITH_CONDITIONS|DEFER_PENDING_REMEDIATION|APPROVE|REJECT)\b",
        rationale_clean,
        _re.IGNORECASE,
    )
    if _m_confirm and _m_confirm.group(1).upper() != _chosen:
        raise ValueError(
            f"Rationale claims to confirm '{_m_confirm.group(1).upper()}', "
            f"which contradicts chosen decision '{_chosen}'."
        )

    entry: dict[str, Any] = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "change_id": change_id,
        "ai_recommendation": ai_rec,
        "ai_score": ai_score,
        "ai_rating": ai_rating,
        "human_decision": human_decision,
        "human_rationale": rationale_clean,
        "approver": approver.strip(),
        "override": override,
        "injection_suspected": bool(injection_suspected),
        "input_hash": input_hash or compute_input_hash({"change_id": change_id}),
        "model": model or os.getenv("OPENAI_MODEL", "gpt-4.1-mini"),
        "prompt_version": prompt_version,
        "run_id": run_id or str(uuid.uuid4()),
        "recorded_by": "HUMAN_APPROVAL_GATE",
        "prev_hash": get_last_hash(log_path),
    }
    entry["record_hash"] = compute_record_hash(entry)

    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return {"status": "RECORDED", "entry": entry}


def verify_audit_chain(log_path: Path = DEFAULT_DECISIONS_FILE) -> tuple[bool, list[str]]:
    if not log_path.exists():
        return True, []
    lines = [ln.strip() for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    errors: list[str] = []
    expected_prev = GENESIS_HASH

    for idx, line in enumerate(lines, start=1):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"Line {idx}: invalid JSON ({exc})")
            continue

        if "record_hash" not in rec or "prev_hash" not in rec:
            errors.append(f"Line {idx}: missing hash-chain fields")
            continue

        if rec["prev_hash"] != expected_prev:
            errors.append(f"Line {idx} ({rec.get('change_id', '?')}): prev_hash mismatch")

        if rec["record_hash"] != compute_record_hash(rec):
            errors.append(f"Line {idx} ({rec.get('change_id', '?')}): record_hash tampered")

        expected_prev = rec["record_hash"]

    return (len(errors) == 0), errors
