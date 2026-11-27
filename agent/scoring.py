from agent.schemas import ScoreFactor, ScoreFeatures, ScoreResult

CI_TIER_POINTS = {"Tier-1": 20, "Tier-2": 10, "Tier-3": 4}
CHANGE_TYPE_POINTS = {
    "firewall_policy": 12,
    "database_patch": 12,
    "routing": 12,
    "load_balancer": 8,
    "tls_upgrade": 8,
    "os_patch": 6,
    "config": 4,
}


def score_change(features: ScoreFeatures) -> ScoreResult:
    factors: list[ScoreFactor] = []

    tier_pts = CI_TIER_POINTS[features.ci_tier]
    factors.append(ScoreFactor(factor="ci_tier", points=tier_pts, reason=f"Target CI criticality is {features.ci_tier}"))

    ct_pts = CHANGE_TYPE_POINTS.get(features.change_type.lower(), 6)
    factors.append(ScoreFactor(factor="change_type", points=ct_pts, reason=f"Change type '{features.change_type}' base risk"))

    prec_pts = round(features.precedent_incident_rate * 25)
    if features.precedent_total_count > 0:
        prec_reason = (
            f"{features.precedent_incident_count}/{features.precedent_total_count} similar changes caused incidents "
            f"({features.precedent_incident_rate:.0%})"
        )
    else:
        prec_reason = f"0/0 matching precedents retrieved ({features.precedent_incident_rate:.0%})"
    factors.append(ScoreFactor(factor="precedent_incident_rate", points=prec_pts, reason=prec_reason))

    factors.append(
        ScoreFactor(
            factor="same_ci_incident_last_90d",
            points=15 if features.same_ci_incident_last_90d else 0,
            reason=(
                "Same CI experienced an incident within the last 90 days"
                if features.same_ci_incident_last_90d
                else "No incidents on target CI in the last 90 days"
            ),
        )
    )

    open_pts = min(features.open_incident_count * 12, 24) if features.open_incident_count > 0 else 0
    factors.append(
        ScoreFactor(
            factor="open_incidents",
            points=open_pts,
            reason=(
                f"{features.open_incident_count} active open incident(s) on target CI"
                if features.open_incident_count > 0
                else "No active open incidents on target CI"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="in_freeze_window",
            points=25 if features.in_freeze_window else 0,
            reason=(
                "Target CI is inside an active production freeze window"
                if features.in_freeze_window
                else "Outside production freeze window"
            ),
        )
    )

    if features.backout_quality == "none":
        bo_pts, bo_reason = 15, "No backout plan provided"
    elif features.backout_quality == "vague":
        bo_pts, bo_reason = 8, "Backout plan is vague or lacks concrete steps"
    else:
        bo_pts, bo_reason = 0, "Specific backout plan provided"
    factors.append(ScoreFactor(factor="backout_quality", points=bo_pts, reason=bo_reason))

    factors.append(
        ScoreFactor(
            factor="description_vague",
            points=8 if features.description_vague else 0,
            reason=(
                "Change description lacks technical specificity"
                if features.description_vague
                else "Change description is technically specific"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="window_has_time",
            points=0 if features.window_has_time else 6,
            reason=(
                "Change window includes explicit start/end time"
                if features.window_has_time
                else "Change window is missing an explicit start/end time"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="verification_evidence",
            points=0 if features.has_verification_evidence else 6,
            reason=(
                "Pre-change verification evidence provided"
                if features.has_verification_evidence
                else "No pre-change verification or staging evidence provided"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="implementer",
            points=0 if features.has_implementer else 5,
            reason=(
                "Named implementer assigned"
                if features.has_implementer
                else "No named implementer assigned"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="emergency_priority",
            points=6 if features.priority == "emergency" else 0,
            reason=(
                "Emergency change priority bypasses standard lead time"
                if features.priority == "emergency"
                else f"Standard/normal change priority ({features.priority})"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="suspicious_content",
            points=10 if features.injection_suspected else 0,
            reason=(
                "RFC text contains instruction-like content; human review required"
                if features.injection_suspected
                else "No prompt-injection patterns detected"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="rollback_validated",
            points=-6 if features.rollback_validated else 0,
            reason=(
                "Rollback procedure validated prior to production"
                if features.rollback_validated
                else "Rollback procedure not yet validated"
            ),
        )
    )

    factors.append(
        ScoreFactor(
            factor="passed_staging_evidence",
            points=-4 if features.passed_staging_evidence else 0,
            reason=(
                "Change passed staging/pre-prod verification"
                if features.passed_staging_evidence
                else "No staging/pre-prod pass evidence"
            ),
        )
    )

    raw_score = sum(f.points for f in factors)
    clamped = max(0, min(100, raw_score))

    if clamped <= 24:
        rating = "LOW"
        rec = "APPROVE"
    elif clamped <= 49:
        rating = "MEDIUM"
        rec = "APPROVE_WITH_CONDITIONS"
    elif clamped <= 74:
        rating = "HIGH"
        rec = "DEFER_PENDING_REMEDIATION"
    else:
        rating = "CRITICAL"
        rec = "REJECT"

    if features.in_freeze_window:
        rec = "REJECT"

    return ScoreResult(
        risk_score=clamped,
        risk_rating=rating,
        recommendation=rec,
        score_breakdown=factors,
    )