import pytest
from agent.schemas import ScoreFeatures
from agent.scoring import score_change
from agent.tools import (
    DECISIONS_FILE,
    RUN_STATE,
    get_change,
    get_ci_context,
    propose_cab_decision,
)


def _base_low_features(**overrides) -> ScoreFeatures:
    data = {
        "ci_tier": "Tier-3",
        "change_type": "config",
        "precedent_incident_rate": 0.0,
        "same_ci_incident_last_90d": False,
        "open_incident_count": 0,
        "in_freeze_window": False,
        "backout_quality": "specific",
        "description_vague": False,
        "window_has_time": True,
        "has_verification_evidence": True,
        "has_implementer": True,
        "rollback_validated": False,
        "passed_staging_evidence": False,
    }
    data.update(overrides)
    return ScoreFeatures(**data)


def test_determinism_identical_outputs():
    f = _base_low_features(ci_tier="Tier-1", change_type="firewall_policy", precedent_incident_rate=0.67)
    r1 = score_change(f)
    r2 = score_change(f)
    assert r1 == r2
    assert r1.risk_score == 49
    assert r1.risk_rating == "MEDIUM"


def test_bounds_lower_clamp_zero():
    f = _base_low_features(rollback_validated=True, passed_staging_evidence=True)
    # Tier-3 (5) + config (5) - 5 - 5 = 0
    r = score_change(f)
    assert r.risk_score == 0
    assert r.risk_rating == "LOW"
    assert r.recommendation == "APPROVE"


def test_bounds_upper_clamp_100():
    f = _base_low_features(
        ci_tier="Tier-1",
        change_type="firewall_policy",
        precedent_incident_rate=1.0,
        same_ci_incident_last_90d=True,
        open_incident_count=5,  # capped at 16
        in_freeze_window=True,
        backout_quality="none",
        description_vague=True,
        window_has_time=False,
        has_verification_evidence=False,
        has_implementer=False,
    )
    r = score_change(f)
    assert r.risk_score == 100
    assert r.risk_rating == "CRITICAL"
    assert r.recommendation == "REJECT"


@pytest.mark.parametrize(
    "overrides,expected_rating,expected_rec",
    [
        ({"ci_tier": "Tier-3", "change_type": "config"}, "LOW", "APPROVE"),  # 10
        ({"ci_tier": "Tier-2", "change_type": "database_patch", "backout_quality": "vague"}, "MEDIUM", "APPROVE_WITH_CONDITIONS"),  # 30
        ({"ci_tier": "Tier-1", "change_type": "firewall_policy", "precedent_incident_rate": 0.67, "same_ci_incident_last_90d": True}, "HIGH", "DEFER_PENDING_REMEDIATION"),  # 54
        ({"ci_tier": "Tier-1", "change_type": "firewall_policy", "in_freeze_window": True, "backout_quality": "none", "description_vague": True}, "CRITICAL", "REJECT"),  # 80
    ],
)
def test_rating_and_recommendation_thresholds(overrides, expected_rating, expected_rec):
    r = score_change(_base_low_features(**overrides))
    assert r.risk_rating == expected_rating
    assert r.recommendation == expected_rec


def test_freeze_window_forces_reject_even_when_medium():
    # Tier-3 (5) + config (5) + freeze (25) = 35 (MEDIUM), must still REJECT
    r = score_change(_base_low_features(in_freeze_window=True))
    assert r.risk_score == 33
    assert r.risk_rating == "MEDIUM"
    assert r.recommendation == "REJECT"


def test_unknown_ci_returns_not_found():
    RUN_STATE.reset()
    res = get_ci_context("UNKNOWN-LB-99")
    assert res["status"] == "not_found"


def test_propose_decision_does_not_write_file():
    RUN_STATE.reset()
    existed_before = DECISIONS_FILE.exists()
    size_before = DECISIONS_FILE.stat().st_size if existed_before else 0
    res = propose_cab_decision("RFC-2026-7801", "APPROVE_WITH_CONDITIONS", "Needs diff review")
    assert res["status"] == "PENDING_HUMAN_APPROVAL"
    size_after = DECISIONS_FILE.stat().st_size if DECISIONS_FILE.exists() else 0
    assert size_after == size_before


def test_tool_call_cap_enforced():
    RUN_STATE.reset()
    for _ in range(8):
        get_change("RFC-2026-7801")
    with pytest.raises(RuntimeError, match="Tool call limit exceeded"):
        get_change("RFC-2026-7801")
