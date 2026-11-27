from agent.scoring import ScoreFeatures, score_change
from agent.simulator import (
    REMEDIATION_SPECS,
    get_remediation_status,
    simulate,
    suggest_remediation_plan,
)


def _make_features(**overrides) -> ScoreFeatures:
    defaults = dict(
        ci_tier="Tier-2",
        change_type="config",
        precedent_incident_rate=0.0,
        same_ci_incident_last_90d=False,
        open_incident_count=0,
        in_freeze_window=False,
        backout_quality="specific",
        description_vague=False,
        window_has_time=True,
        has_verification_evidence=True,
        has_implementer=True,
        rollback_validated=True,
        passed_staging_evidence=True,
        priority="normal",
        injection_suspected=False,
    )
    defaults.update(overrides)
    return ScoreFeatures(**defaults)


def test_d1_empty_fixes_matches_baseline_exactly():
    """simulate(features, fixes=[]) returns exact baseline score, rating, recommendation, and delta 0."""
    base = _make_features(ci_tier="Tier-1", same_ci_incident_last_90d=True, rollback_validated=False)
    expected = score_change(base)
    out = simulate(base, fixes=[])

    assert out["before_score"] == expected.risk_score
    assert out["after_score"] == expected.risk_score
    assert out["score_delta"] == 0
    assert out["after_rating"] == expected.risk_rating
    assert out["after_recommendation"] == expected.recommendation


def test_d2_remediations_are_monotonic_and_never_exceed_baseline():
    """Each remediation can only lower or leave score unchanged; applying all fixes <= baseline."""
    base = _make_features(
        ci_tier="Tier-1",
        in_freeze_window=True,
        backout_quality="none",
        rollback_validated=False,
        has_verification_evidence=False,
        passed_staging_evidence=False,
        has_implementer=False,
        description_vague=True,
        window_has_time=False,
        injection_suspected=False,
    )
    for key in REMEDIATION_SPECS:
        single = simulate(base, fixes=[key])
        assert single["after_score"] <= single["before_score"], f"{key} increased score!"

    all_out = simulate(base, fixes=list(REMEDIATION_SPECS.keys()))
    assert all_out["after_score"] <= all_out["before_score"]

    statuses = {s["key"]: s for s in get_remediation_status(base)}
    assert statuses["clear_suspicious_content"]["applicable"] is False
    assert statuses["clear_suspicious_content"]["na_reason"] == "not applicable"


def test_d3_rfc_7900_messy_shows_before_after_drop():
    """RFC-2026-7900 (messy) drops significantly when remediations are applied and ranks top fixes."""
    rfc_7900_features = _make_features(
        ci_tier="Tier-1",
        change_type="schema",
        in_freeze_window=True,
        backout_quality="none",
        rollback_validated=False,
        description_vague=True,
        window_has_time=False,
        has_verification_evidence=False,
        passed_staging_evidence=False,
        has_implementer=False,
        injection_suspected=False,
    )
    out = simulate(
        rfc_7900_features,
        fixes=["exit_freeze_window", "add_backout_plan", "add_verification_evidence", "assign_implementer"],
    )
    assert out["after_score"] < out["before_score"]
    assert out["score_delta"] < 0
    assert len(out["factor_diff"]) > 0

    plan = suggest_remediation_plan(rfc_7900_features)
    assert len(plan) >= 2
    saved = [p["points_saved"] for p in plan]
    assert saved == sorted(saved, reverse=True)


def test_d4_live_cmdb_whatif_matches_documented_weights():
    """Adding an open incident or freeze window changes the score by the exact documented weight."""
    base = _make_features(ci_tier="Tier-3", open_incident_count=0, in_freeze_window=False)
    base_res = score_change(base)

    # 1) Add open incident
    inc_out = simulate(base, cmdb_overrides={"open_incident_count": 1})
    inc_expected = score_change(base.model_copy(update={"open_incident_count": 1}))
    assert inc_out["after_score"] == inc_expected.risk_score
    assert inc_out["score_delta"] == inc_expected.risk_score - base_res.risk_score
    assert inc_out["score_delta"] > 0

    # 2) Enable freeze window
    frz_out = simulate(base, cmdb_overrides={"in_freeze_window": True})
    frz_expected = score_change(base.model_copy(update={"in_freeze_window": True}))
    assert frz_out["after_score"] == frz_expected.risk_score
    assert frz_out["score_delta"] == frz_expected.risk_score - base_res.risk_score
    assert frz_out["after_recommendation"] == "REJECT"