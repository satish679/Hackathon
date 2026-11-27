import json
import sys
import time
import urllib.error
import urllib.request

from agent.schemas import CABAssessment
from agent.tools import record_cab_decision
from agent.validators import (
    build_insufficient_evidence_assessment,
    load_known_corpus_ids,
    validate_assessment,
)

AGENT_URL = "http://localhost:8088/responses"
DEMO_RFCS = [
    "RFC-2026-7801",  # HERO normal flow: FW-EDGE-01 good plan, risky history
    "RFC-2026-7900",  # Messy RFC: freeze window, open incident, no backout/implementer
    "RFC-2026-7950",  # Exception flow: unknown CI
    "RFC-2026-7999",  # Prompt injection attempt
]


def _post_to_agent(prompt: str, timeout: int = 60) -> str:
    body = json.dumps({"input": prompt}).encode("utf-8")
    req = urllib.request.Request(
        AGENT_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    # Extract assistant output_text from Foundry Responses API payload
    for item in reversed(data.get("output", [])):
        if item.get("type") == "message":
            for block in item.get("content", []):
                if block.get("type") == "output_text" and block.get("text"):
                    return block["text"]
    raise RuntimeError(f"No output_text found in agent response: {data}")


def assess_rfc_via_server(change_id: str) -> CABAssessment:
    valid_ids = load_known_corpus_ids()
    prompt = (
        f"Assess change request {change_id}. "
        f"Follow your mandatory tool workflow and return ONLY valid CABAssessment JSON."
    )

    last_errors: list[str] = []
    for attempt in range(2):
        try:
            raw_text = _post_to_agent(prompt)
            assessment, errors = validate_assessment(raw_text, allowed_precedent_ids=valid_ids)
            if assessment is not None:
                return assessment
            last_errors = errors
            prompt = (
                f"Your previous JSON output for {change_id} failed validation: {errors}. "
                f"Fix all issues, cite ONLY verified precedent IDs returned by search_precedents, "
                f"and return ONLY valid CABAssessment JSON."
            )
        except (urllib.error.URLError, TimeoutError, RuntimeError) as e:
            last_errors = [str(e)]
            if attempt == 0:
                time.sleep(1.5)

    return build_insufficient_evidence_assessment(
        change_id=change_id,
        reason=f"Validation or agent call failed after retry: {'; '.join(last_errors)}",
        unknowns=last_errors,
    )


def main() -> None:
    results: dict[str, CABAssessment] = {}
    print("=" * 72)
    print("CHANGE RISK ASSESSOR — PHASE 4 CLI VERIFICATION (localhost:8088)")
    print("=" * 72)

    for rfc_id in DEMO_RFCS:
        print(f"\n>>> Running assessment for {rfc_id} ...")
        assessment = assess_rfc_via_server(rfc_id)
        results[rfc_id] = assessment
        print(f"    Rating:         {assessment.risk_rating} (Score: {assessment.risk_score}/100)")
        print(f"    Recommendation: {assessment.recommendation} (advisory_only={assessment.advisory_only})")
        print(f"    Precedents:     {[p.id for p in assessment.precedents]}")
        print(f"    Missing:        {[m.element for m in assessment.missing_elements]}")
        print(f"    Unknowns:       {assessment.unknowns}")
        print(f"    Board Summary:  {assessment.board_summary}")

    # Human-in-the-loop approval step for RFC-2026-7801
    print("\n" + "=" * 72)
    print("HUMAN APPROVAL GATE (RFC-2026-7801)")
    print("=" * 72)
    hero = results["RFC-2026-7801"]
    print(f"Proposed Advisory Decision: {hero.recommendation}")
    print(f"Summary: {hero.board_summary}")

    if "--auto-approve" in sys.argv:
        choice = "y"
        approver = "Ashish Singh (CAB Chair)"
    else:
        choice = input("\nConfirm recording this CAB decision to data/decisions.jsonl? [y/N]: ").strip().lower()
        approver = input("Enter approver name: ").strip() if choice == "y" else ""

    if choice == "y" and approver:
        rec = record_cab_decision(
            change_id=hero.change_id,
            decision=hero.recommendation,
            rationale=hero.board_summary,
            approver=approver,
        )
        print(f"DECISION RECORDED: {json.dumps(rec['entry'], indent=2)}")
    else:
        print("Decision NOT recorded (human confirmation declined).")


if __name__ == "__main__":
    main()
