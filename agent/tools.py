import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any

from agent.audit import append_audit_record, compute_input_hash
from agent.features import extract_features_and_missing
from agent.retrieval import HybridPrecedentRetriever
from agent.schemas import ScoreFeatures
from agent.scoring import score_change
from agent.security import detect_prompt_injection, wrap_untrusted_rfc

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DECISIONS_FILE = DATA_DIR / "decisions.jsonl"
MAX_TOOL_CALLS_PER_RUN = 8


class RunState:
    def __init__(self) -> None:
        self.reset()

    def reset(self, change_id: str | None = None) -> None:
        self.active_change_id: str | None = change_id
        self.call_count: int = 0
        self.retrieved_ids: set[str] = set()
        self.retrieved_precedents: list[dict[str, Any]] = []
        self.last_rfc: dict[str, Any] | None = None
        self.last_ci: dict[str, Any] | None = None
        self.last_score_result: dict[str, Any] | None = None
        self.last_missing_elements: list[dict[str, Any]] = []
        self.last_unknowns: list[str] = []
        self.injection_suspected: bool = False
        self.injection_evidence: list[dict[str, Any]] = []

    def bump(self) -> None:
        self.call_count += 1
        if self.call_count > MAX_TOOL_CALLS_PER_RUN:
            raise RuntimeError(
                f"Tool call limit exceeded ({MAX_TOOL_CALLS_PER_RUN} max per run)."
            )


RUN_STATE = RunState()
_RETRIEVER: HybridPrecedentRetriever | None = None


def _get_retriever() -> HybridPrecedentRetriever:
    global _RETRIEVER
    if _RETRIEVER is None:
        _RETRIEVER = HybridPrecedentRetriever()
    return _RETRIEVER


def _load_json(filename: str) -> list[dict[str, Any]]:
    return json.loads((DATA_DIR / filename).read_text(encoding="utf-8"))


def _precedent_sort_key(p: dict[str, Any]) -> tuple[int, int, str]:
    ptype = str(p.get("type", "")).lower()
    outcome = str(p.get("outcome", "")).lower()
    sev = str(p.get("severity", "")).upper()
    sev_rank = {"SEV1": 0, "P1": 0, "CRITICAL": 0, "SEV2": 1, "P2": 1, "HIGH": 1, "SEV3": 2, "P3": 2}.get(sev, 3)

    if ptype == "incident" or "incident" in outcome:
        return (0, sev_rank, str(p.get("id", "")))
    if ptype == "pir":
        return (1, sev_rank, str(p.get("id", "")))
    return (2, 9, str(p.get("id", "")))


def get_change(
    change_id: Annotated[str, "The RFC identifier, e.g. RFC-2026-7801"],
) -> dict[str, Any]:
    """Fetch an RFC record by change_id, run pre-LLM injection detection, and wrap untrusted text."""
    normalized = change_id.strip().lower()
    if (RUN_STATE.last_score_result is not None) or (RUN_STATE.active_change_id is not None and RUN_STATE.active_change_id != normalized):
        RUN_STATE.reset(change_id=normalized)
    RUN_STATE.bump()

    rfcs = _load_json("rfcs.json")
    for r in rfcs:
        if r["change_id"].lower() == normalized:
            suspected, evidence = detect_prompt_injection(r)
            RUN_STATE.last_rfc = r
            RUN_STATE.injection_suspected = suspected
            RUN_STATE.injection_evidence = [e.model_dump() for e in evidence]
            return {
                "status": "found",
                "rfc": wrap_untrusted_rfc(r),
                "injection_suspected": suspected,
                "injection_evidence": RUN_STATE.injection_evidence,
            }
    return {"status": "not_found", "change_id": change_id}


def get_ci_context(
    ci: Annotated[str, "Configuration Item name, e.g. FW-EDGE-01"],
) -> dict[str, Any]:
    """Fetch CMDB CI context including enriched outcomes for every recent change."""
    RUN_STATE.bump()
    cis = _load_json("cis.json")
    changes_by_id = {(c.get("id") or c.get("change_id")): c for c in _load_json("changes.json")}
    incidents_by_chg = {inc.get("related_change"): (inc.get("id") or inc.get("incident_id")) for inc in _load_json("incidents.json") if inc.get("related_change")}

    for c in cis:
        if c["ci"].lower() == ci.strip().lower():
            enriched_recent: list[str] = []
            for chg_id in c.get("recent_changes", []):
                chg = changes_by_id.get(chg_id)
                inc_id = incidents_by_chg.get(chg_id)
                if inc_id:
                    enriched_recent.append(f"{chg_id} caused {inc_id}")
                elif chg and "incident" in str(chg.get("outcome", "")).lower():
                    enriched_recent.append(f"{chg_id} caused incident")
                else:
                    enriched_recent.append(f"{chg_id} clean")

            ci_record = dict(c)
            ci_record["recent_changes_with_outcomes"] = enriched_recent
            RUN_STATE.last_ci = ci_record
            return {"status": "found", "ci_context": ci_record}
    RUN_STATE.last_ci = None
    return {"status": "not_found", "ci": ci}


def search_precedents(
    query: Annotated[str, "Technical description of the change to match against historical records"],
    ci_type: Annotated[str, "Exact CI type filter, e.g. firewall, database, load_balancer, router, server"],
    k: Annotated[int, "Maximum number of precedents to return (1-8)"] = 5,
) -> dict[str, Any]:
    """Hybrid BM25 + dense vector precedent search with strict ci_type filtering, ordered incident-first."""
    RUN_STATE.bump()
    k = max(1, min(int(k), 8))
    results = _get_retriever().search(query=query, ci_type=ci_type, k=k)
    ordered = sorted(results, key=_precedent_sort_key)
    RUN_STATE.retrieved_precedents = ordered
    for r in ordered:
        RUN_STATE.retrieved_ids.add(r["id"])
    return {
        "status": "ok",
        "ci_type": ci_type,
        "count": len(ordered),
        "precedents": ordered,
    }


def score_change_tool(
    change_id: Annotated[str, "The RFC identifier to score deterministically from CMDB and historical changes"],
) -> dict[str, Any]:
    """Deterministically extract all ScoreFeatures in Python and compute the 0-100 risk score (independent of RUN_STATE)."""
    RUN_STATE.bump()
    rfcs = _load_json("rfcs.json")
    rfc = next((r for r in rfcs if r["change_id"].lower() == change_id.strip().lower()), None)
    if not rfc:
        return {"status": "not_found", "change_id": change_id}

    suspected, evidence = detect_prompt_injection(rfc)
    evidence_dicts = [e.model_dump() for e in evidence]

    cis_data = _load_json("cis.json")
    changes_data = _load_json("changes.json")
    incidents_data = _load_json("incidents.json")

    target_ci_name = str(rfc.get("ci", "")).strip().lower()
    ci_ctx = next((c for c in cis_data if str(c.get("ci", "")).strip().lower() == target_ci_name), None)

    features, missing, unknowns = extract_features_and_missing(
        rfc=rfc,
        ci_ctx=ci_ctx,
        precedents=[],
        incidents_data=incidents_data,
        injection_suspected=suspected,
        changes_data=changes_data,
        cis_data=cis_data,
    )
    result = score_change(features).model_dump()
    missing_dicts = [m.model_dump() for m in missing]

    RUN_STATE.last_rfc = rfc
    RUN_STATE.last_ci = ci_ctx
    RUN_STATE.injection_suspected = suspected
    RUN_STATE.injection_evidence = evidence_dicts
    RUN_STATE.last_score_result = result
    RUN_STATE.last_score_features = features.model_dump()
    RUN_STATE.last_missing_elements = missing_dicts
    RUN_STATE.last_unknowns = unknowns

    return {
        "status": "ok",
        "features_computed_in_python": features.model_dump(),
        "score_result": result,
        "missing_elements": missing_dicts,
        "unknowns": unknowns,
        "injection_suspected": suspected,
        "injection_evidence": evidence_dicts,
    }


def propose_cab_decision(
    change_id: Annotated[str, "RFC identifier"],
    recommendation: Annotated[str, "APPROVE | APPROVE_WITH_CONDITIONS | DEFER_PENDING_REMEDIATION | REJECT"],
    rationale: Annotated[str, "Advisory rationale summarizing risk and evidence"],
) -> dict[str, Any]:
    """Read-only mock write: stages a PENDING_HUMAN_APPROVAL proposal without writing to disk."""
    RUN_STATE.bump()
    mock_ticket_payload = {
        "target_system": "ITSM_CAB_TICKET_API (SIMULATED)",
        "method": "PATCH",
        "endpoint": f"/api/v1/changes/{change_id}/cab-decision",
        "body": {
            "change_id": change_id,
            "cab_status": recommendation,
            "advisory_score": (RUN_STATE.last_score_result or {}).get("risk_score"),
            "advisory_rating": (RUN_STATE.last_score_result or {}).get("risk_rating"),
            "rationale": rationale,
            "requires_human_approver": True,
        },
    }
    return {
        "status": "PENDING_HUMAN_APPROVAL",
        "advisory_only": True,
        "change_id": change_id,
        "proposed_decision": recommendation,
        "rationale": rationale,
        "mock_ticket_payload": mock_ticket_payload,
        "message": "Action held for human approval. Explicit human CAB confirmation is required before recording.",
    }


def record_cab_decision(
    change_id: str,
    decision: str,
    rationale: str,
    approver: str,
    ai_recommendation: str | None = None,
    ai_score: int | None = None,
    ai_rating: str | None = None,
    injection_suspected: bool = False,
    input_hash: str | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Human-only write function (NOT exposed to the LLM). Appends hash-chained decision to data/decisions.jsonl."""
    return append_audit_record(
        change_id=change_id,
        human_decision=decision,
        human_rationale=rationale,
        approver=approver,
        ai_recommendation=ai_recommendation,
        ai_score=ai_score,
        ai_rating=ai_rating,
        injection_suspected=injection_suspected,
        input_hash=input_hash or compute_input_hash(RUN_STATE.last_rfc or {"change_id": change_id}),
        run_id=run_id,
        log_path=DECISIONS_FILE,
    )
