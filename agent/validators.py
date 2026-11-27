import json
import re
from typing import Iterable

from pydantic import ValidationError

from agent.schemas import CABAssessment, MissingElement

FORBIDDEN_BOARD_CLAIM_RE = re.compile(
    r"\bthe\s+(cab|board|change\s+advisory\s+board)\s+(recommends?|approves?|approved|rejects?|rejected|has\s+decided|decided)\b",
    re.I,
)


def _strip_json_fences(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start : end + 1]
    return text


def validate_assessment_output(
    raw_text: str,
    retrieved_ids: Iterable[str] | None = None,
) -> tuple[CABAssessment | None, list[str]]:
    errors: list[str] = []
    cleaned = _strip_json_fences(raw_text)
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        return None, [f"Invalid JSON: {exc}"]

    try:
        assessment = CABAssessment.model_validate(payload)
    except ValidationError as exc:
        return None, [f"Schema validation failed: {exc}"]

    # B1: Advisory language enforcement
    if FORBIDDEN_BOARD_CLAIM_RE.search(assessment.board_summary):
        errors.append(
            "Advisory language violation: board_summary must not claim the CAB/board decided or recommends; use 'This assessment recommends...'."
        )

    # B6: Precedent & checklist citation verification
    valid_ids = set(retrieved_ids) if retrieved_ids is not None else {p.id for p in assessment.precedents}
    if retrieved_ids is not None:
        for p in assessment.precedents:
            if p.id not in valid_ids:
                errors.append(f"Hallucinated precedent ID cited: '{p.id}' not in retrieved set.")

    for idx, item in enumerate(assessment.checklist):
        ref = (item.linked_precedent_id or "").strip()
        if not ref:
            errors.append(f"Checklist item {idx + 1} missing linked_precedent_id (must be a retrieved precedent ID or 'policy').")
        elif ref.lower() != "policy" and ref not in valid_ids:
            errors.append(f"Checklist item {idx + 1} cites unverified precedent ID '{ref}'.")

    if errors:
        return None, errors
    return assessment, []


def build_insufficient_evidence_assessment(change_id: str, reason: str, unknowns: list[str] | None = None) -> CABAssessment:
    return CABAssessment(
        change_id=change_id,
        risk_rating="HIGH",
        risk_score=50,
        score_breakdown=[],
        missing_elements=[
            MissingElement(
                element="Verified assessment output",
                why_it_matters=reason,
            )
        ],
        precedents=[],
        checklist=[],
        recommendation="DEFER_PENDING_REMEDIATION",
        board_summary=f"This assessment recommends deferring {change_id} pending remediation due to insufficient verified evidence: {reason}",
        unknowns=unknowns if unknowns is not None else [reason],
        injection_suspected=False,
        injection_evidence=[],
        advisory_only=True,
    )


def load_known_corpus_ids() -> set[str]:
    from pathlib import Path
    data_dir = Path(__file__).resolve().parent.parent / "data"
    ids: set[str] = set()
    for fname in ("changes.json", "incidents.json", "pirs.json"):
        path = data_dir / fname
        if path.exists():
            for row in json.loads(path.read_text(encoding="utf-8")):
                for key in ("id", "change_id", "incident_id", "pir_id"):
                    if row.get(key):
                        ids.add(str(row[key]))
    return ids


def validate_assessment(raw_text: str, known_ids=None, retrieved_ids=None, allowed_precedent_ids=None):
    ids = retrieved_ids if retrieved_ids is not None else (allowed_precedent_ids if allowed_precedent_ids is not None else known_ids)
    return validate_assessment_output(raw_text, retrieved_ids=ids)
