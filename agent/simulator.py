from typing import Any

from agent.scoring import ScoreFeatures, score_change

REMEDIATION_SPECS: dict[str, dict[str, Any]] = {
    "exit_freeze_window": {
        "label": "Reschedule outside change freeze window",
        "is_applicable": lambda f: bool(f.in_freeze_window),
        "na_reason": "already satisfied",
        "apply": lambda f: {"in_freeze_window": False},
    },
    "add_backout_plan": {
        "label": "Attach and validate a specific backout plan",
        "is_applicable": lambda f: (f.backout_quality != "specific") or (not f.rollback_validated),
        "na_reason": "already satisfied",
        "apply": lambda f: {"backout_quality": "specific", "rollback_validated": True},
    },
    "add_verification_evidence": {
        "label": "Attach pre-change verification & staging evidence",
        "is_applicable": lambda f: (not f.has_verification_evidence) or (not f.passed_staging_evidence),
        "na_reason": "already satisfied",
        "apply": lambda f: {"has_verification_evidence": True, "passed_staging_evidence": True},
    },
    "assign_implementer": {
        "label": "Assign a named implementer",
        "is_applicable": lambda f: not f.has_implementer,
        "na_reason": "already satisfied",
        "apply": lambda f: {"has_implementer": True},
    },
    "clarify_description": {
        "label": "Clarify vague change description & time window",
        "is_applicable": lambda f: bool(f.description_vague) or (not f.window_has_time),
        "na_reason": "already satisfied",
        "apply": lambda f: {"description_vague": False, "window_has_time": True},
    },
    "clear_suspicious_content": {
        "label": "Sanitize suspicious prompt-injection text",
        "is_applicable": lambda f: bool(f.injection_suspected),
        "na_reason": "not applicable",
        "apply": lambda f: {"injection_suspected": False},
    },
}


def _result_to_dict(res: Any) -> dict[str, Any]:
    if hasattr(res, "model_dump"):
        return res.model_dump()
    if isinstance(res, dict):
        return dict(res)
    return {
        "risk_score": getattr(res, "risk_score", 0),
        "risk_rating": getattr(res, "risk_rating", "UNKNOWN"),
        "recommendation": getattr(res, "recommendation", "DEFER_PENDING_REMEDIATION"),
        "factors": getattr(res, "factors", []),
    }


def _index_factors(factors: list[Any]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for item in factors or []:
        d = item.model_dump() if hasattr(item, "model_dump") else (dict(item) if isinstance(item, dict) else vars(item))
        name = str(d.get("factor") or d.get("name") or "unknown")
        pts = int(d.get("points", 0) or 0)
        reason = str(d.get("reason", ""))
        indexed[name] = {"factor": name, "points": pts, "reason": reason}
    return indexed


def _build_factor_diff(before_factors: list[Any], after_factors: list[Any]) -> list[dict[str, Any]]:
    b_map = _index_factors(before_factors)
    a_map = _index_factors(after_factors)
    all_names = list(dict.fromkeys(list(b_map.keys()) + list(a_map.keys())))
    rows: list[dict[str, Any]] = []
    for name in all_names:
        b_pts = b_map.get(name, {}).get("points", 0)
        a_pts = a_map.get(name, {}).get("points", 0)
        rows.append({
            "factor": name,
            "before_pts": b_pts,
            "after_pts": a_pts,
            "delta_pts": a_pts - b_pts,
            "reason": a_map.get(name, {}).get("reason") or b_map.get(name, {}).get("reason", ""),
        })
    return rows


def get_remediation_status(base_features: ScoreFeatures) -> list[dict[str, Any]]:
    """Return applicability and disabled-state metadata for every remediation checkbox."""
    statuses: list[dict[str, Any]] = []
    for key, spec in REMEDIATION_SPECS.items():
        applicable = bool(spec["is_applicable"](base_features))
        statuses.append({
            "key": key,
            "label": spec["label"],
            "applicable": applicable,
            "na_reason": None if applicable else spec["na_reason"],
        })
    return statuses


def simulate(
    features: ScoreFeatures,
    fixes: list[str] | None = None,
    cmdb_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Deterministically simulate remediation fixes and/or CMDB what-if overrides
    using the exact ScoreFeatures object from the assessment.
    """
    fixes = fixes or []
    cmdb_overrides = cmdb_overrides or {}

    base_res = _result_to_dict(score_change(features))
    updates: dict[str, Any] = {}
    applied_actions: list[str] = []

    # Only apply applicable remediations (monotonic: never degrades an already-satisfied field)
    for key in fixes:
        spec = REMEDIATION_SPECS.get(key)
        if spec and spec["is_applicable"](features):
            updates.update(spec["apply"](features))
            applied_actions.append(spec["label"])

    # Apply Live CMDB What-If overrides
    for key, val in cmdb_overrides.items():
        if val is not None and key in ScoreFeatures.model_fields:
            updates[key] = val
            applied_actions.append(f"CMDB What-If: {key}={val}")

    sim_features = features.model_copy(update=updates) if updates else features
    sim_res = _result_to_dict(score_change(sim_features))

    return {
        "before_score": base_res["risk_score"],
        "after_score": sim_res["risk_score"],
        "score_delta": sim_res["risk_score"] - base_res["risk_score"],
        "before_rating": base_res["risk_rating"],
        "after_rating": sim_res["risk_rating"],
        "before_recommendation": base_res["recommendation"],
        "after_recommendation": sim_res["recommendation"],
        "applied_actions": applied_actions,
        "factor_diff": _build_factor_diff(base_res.get("score_breakdown") or base_res.get("factors", []), sim_res.get("score_breakdown") or sim_res.get("factors", [])),
        "simulated_result": sim_res,
    }


def simulate_what_if(
    base_features: ScoreFeatures,
    remediations: dict[str, bool] | None = None,
    cmdb_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Backwards-compatible wrapper around simulate()."""
    fixes = [k for k, enabled in (remediations or {}).items() if enabled]
    return simulate(base_features, fixes=fixes, cmdb_overrides=cmdb_overrides)


def suggest_remediation_plan(base_features: ScoreFeatures) -> list[dict[str, Any]]:
    """Rank single-step applicable remediations by points saved (largest drop first)."""
    ranked: list[dict[str, Any]] = []
    for key, spec in REMEDIATION_SPECS.items():
        if not spec["is_applicable"](base_features):
            continue
        sim = simulate(base_features, fixes=[key])
        points_saved = sim["before_score"] - sim["after_score"]
        if points_saved > 0 or sim["after_recommendation"] != sim["before_recommendation"]:
            ranked.append({
                "action_key": key,
                "label": spec["label"],
                "points_saved": points_saved,
                "score_delta": sim["score_delta"],
                "after_score": sim["after_score"],
                "after_rating": sim["after_rating"],
                "after_recommendation": sim["after_recommendation"],
            })
    ranked.sort(key=lambda x: (-x["points_saved"], x["after_score"]))
    return ranked