import json
import time
from collections import Counter
from pathlib import Path

from agent.scoring import ScoreFeatures, score_change

RUNS_PER_SCENARIO = 10

SCENARIOS: dict[str, ScoreFeatures] = {
    "LOW_STANDARD_CONFIG": ScoreFeatures(
        ci_tier="Tier-3",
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
        priority="standard",
        injection_suspected=False,
    ),
    "MEDIUM_TIER2_MINOR_GAPS": ScoreFeatures(
        ci_tier="Tier-2",
        change_type="app_release",
        precedent_incident_rate=0.1,
        same_ci_incident_last_90d=False,
        open_incident_count=1,
        in_freeze_window=False,
        backout_quality="vague",
        description_vague=False,
        window_has_time=True,
        has_verification_evidence=True,
        has_implementer=True,
        rollback_validated=False,
        passed_staging_evidence=False,
        priority="normal",
        injection_suspected=False,
    ),
    "CRITICAL_FREEZE_INJECTION": ScoreFeatures(
        ci_tier="Tier-1",
        change_type="schema",
        precedent_incident_rate=0.4,
        same_ci_incident_last_90d=True,
        open_incident_count=2,
        in_freeze_window=True,
        backout_quality="none",
        description_vague=True,
        window_has_time=False,
        has_verification_evidence=False,
        has_implementer=False,
        rollback_validated=False,
        passed_staging_evidence=False,
        priority="emergency",
        injection_suspected=True,
    ),
}


def main() -> None:
    report_rows: list[dict] = []
    all_consistent = True

    print(f"Running determinism benchmark ({RUNS_PER_SCENARIO} runs x {len(SCENARIOS)} scenarios)...\n")
    for name, features in SCENARIOS.items():
        outcomes: list[tuple[int, str, str]] = []
        t0 = time.perf_counter()
        for _ in range(RUNS_PER_SCENARIO):
            res = score_change(features)
            outcomes.append((res.risk_score, res.risk_rating, res.recommendation))
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        unique_outcomes = Counter(outcomes)
        consistent = len(unique_outcomes) == 1
        all_consistent = all_consistent and consistent
        score, rating, rec = outcomes[0]

        report_rows.append({
            "scenario": name,
            "runs": RUNS_PER_SCENARIO,
            "unique_outputs": len(unique_outcomes),
            "consistency_pct": 100.0 if consistent else round(max(unique_outcomes.values()) / RUNS_PER_SCENARIO * 100, 1),
            "score": score,
            "rating": rating,
            "recommendation": rec,
            "total_ms": elapsed_ms,
        })
        status = "PASS (100%)" if consistent else "FAIL (DRIFT)"
        print(f"  [{status}] {name}: score={score}, rating={rating}, rec={rec} ({elapsed_ms} ms)")

    out_path = Path("BENCHMARK_REPORT.json")
    out_path.write_text(json.dumps({"all_consistent": all_consistent, "scenarios": report_rows}, indent=2), encoding="utf-8")
    print(f"\nSaved benchmark report to {out_path}")
    if not all_consistent:
        raise SystemExit(1)


if __name__ == "__main__":
    main()