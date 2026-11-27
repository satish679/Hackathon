import json
import time
from datetime import datetime, timezone
from pathlib import Path

from agent.cli_runner import assess_rfc_via_server

RFCS = ["RFC-2026-7801", "RFC-2026-7720", "RFC-2026-7900", "RFC-2026-7950", "RFC-2026-7999"]
RUNS_PER_RFC = 10


def main():
    report = {
        "benchmark_type": "live_agent_pipeline",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "runs_per_rfc": RUNS_PER_RFC,
        "results": {},
    }

    for rfc_id in RFCS:
        runs = []
        errors = 0
        for i in range(RUNS_PER_RFC):
            try:
                res = assess_rfc_via_server(rfc_id)
                d = res.model_dump() if hasattr(res, "model_dump") else dict(res)
                runs.append(d)
                print(
                    f"[{rfc_id}] run {i+1:2d}/{RUNS_PER_RFC}: "
                    f"score={d.get('risk_score')} rating={d.get('risk_rating')} rec={d.get('recommendation')}",
                    flush=True,
                )
            except Exception as e:
                errors += 1
                print(f"[{rfc_id}] run {i+1:2d}/{RUNS_PER_RFC}: ERROR {e}", flush=True)
            time.sleep(0.2)

        scores = [r.get("risk_score") for r in runs]
        ratings = [r.get("risk_rating") for r in runs]
        recs = [r.get("recommendation") for r in runs]
        core_identical = (
            len(runs) == RUNS_PER_RFC
            and len(set(scores)) == 1
            and len(set(ratings)) == 1
            and len(set(recs)) == 1
        )

        all_keys = sorted({k for r in runs for k in r.keys()})
        varying = [
            k for k in all_keys
            if len({json.dumps(r.get(k), sort_keys=True) for r in runs}) > 1
        ]

        report["results"][rfc_id] = {
            "completed_runs": len(runs),
            "errors": errors,
            "risk_score": scores[0] if scores else None,
            "unique_scores": sorted(set(scores)),
            "risk_rating": ratings[0] if ratings else None,
            "recommendation": recs[0] if recs else None,
            "core_identical_across_runs": core_identical,
            "varying_fields": varying,
        }

    Path("BENCHMARK_REPORT.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n" + "=" * 105)
    print(f"{'RFC':15s} | {'Score':5s} | {'Rating':8s} | {'Recommendation':26s} | {'Identical?':10s} | Varying Fields")
    print("-" * 105)
    for rfc_id, r in report["results"].items():
        ident = "YES" if r["core_identical_across_runs"] else "NO"
        print(
            f"{rfc_id:15s} | {str(r['risk_score']):5s} | {str(r['risk_rating']):8s} | "
            f"{str(r['recommendation']):26s} | {ident:10s} | {', '.join(r['varying_fields']) or 'none'}"
        )
    print("\nSaved pipeline-level results to BENCHMARK_REPORT.json")


if __name__ == "__main__":
    main()