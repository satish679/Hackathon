import json
from pathlib import Path

from agent import tools
from agent.features import extract_features_and_missing
from agent.schemas import CABAssessment
from agent.scoring import ScoreFeatures
from agent.simulator import simulate


def test_step1_case_insensitive_precedent_type_with_real_retriever():
    """Real retriever returns type='CHANGE'; extract_features_and_missing must count FW-EDGE-01 incidents (> 0)."""
    tools.RUN_STATE.reset()
    rfcs = json.loads(Path("data/rfcs.json").read_text(encoding="utf-8"))
    cis = json.loads(Path("data/cis.json").read_text(encoding="utf-8"))
    incidents = json.loads(Path("data/incidents.json").read_text(encoding="utf-8"))

    rfc = next(r for r in rfcs if r["change_id"] == "RFC-2026-7801")
    ci_ctx = next(c for c in cis if c["ci"] == "FW-EDGE-01")

    q = f"{rfc['ci']} {rfc['title']} {rfc['description']}"
    ret = tools.search_precedents(q, "firewall", k=5)
    features, _, _ = extract_features_and_missing(
        rfc=rfc,
        ci_ctx=ci_ctx,
        precedents=ret["precedents"],
        incidents_data=incidents,
    )
    assert features.precedent_total_count > 0
    assert features.precedent_incident_count > 0


def test_step2_score_change_tool_independent_of_run_state_and_llm_query():
    """score_change_tool must produce identical score & precedent rate regardless of RUN_STATE.retrieved_precedents."""
    tools.RUN_STATE.reset()
    tools.RUN_STATE.retrieved_precedents = []
    out_empty = tools.score_change_tool("RFC-2026-7801")

    tools.RUN_STATE.reset()
    tools.RUN_STATE.retrieved_precedents = [
        {"id": "FAKE-1", "type": "CHANGE", "outcome": "SUCCESS"},
        {"id": "FAKE-2", "type": "CHANGE", "outcome": "SUCCESS"},
    ]
    out_polluted = tools.score_change_tool("RFC-2026-7801")

    assert out_empty["status"] == "ok"
    assert out_empty["score_result"]["risk_score"] == out_polluted["score_result"]["risk_score"]
    assert out_empty["features_computed_in_python"] == out_polluted["features_computed_in_python"]
    assert out_empty["features_computed_in_python"]["precedent_total_count"] > 0


def test_step3_persisted_score_features_and_zero_delta_simulator():
    """CABAssessment persists exact ScoreFeatures and simulate(features, fixes=[]) yields delta 0."""
    tools.RUN_STATE.reset()
    out = tools.score_change_tool("RFC-2026-7801")
    sf = ScoreFeatures.model_validate(out["features_computed_in_python"])
    sr = out["score_result"]

    assessment = CABAssessment(
        change_id="RFC-2026-7801",
        risk_rating=sr["risk_rating"],
        risk_score=sr["risk_score"],
        score_breakdown=sr["score_breakdown"],
        missing_elements=out["missing_elements"],
        precedents=[],
        checklist=[],
        recommendation=sr["recommendation"],
        board_summary="Advisory test summary.",
        unknowns=out["unknowns"],
        score_features=sf.model_dump(),
    )
    persisted = ScoreFeatures.model_validate(assessment.score_features)
    sim = simulate(persisted, fixes=[])
    assert sim["before_score"] == assessment.risk_score
    assert sim["after_score"] == assessment.risk_score
    assert sim["score_delta"] == 0
    assert sim["after_rating"] == assessment.risk_rating
    assert sim["after_recommendation"] == assessment.recommendation
