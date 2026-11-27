# Live Demo Walkthrough — Team 02 (Avengers)

Start the app in one terminal (`./start.sh` on macOS/Linux or `.\run.ps1` on Windows) and open `http://localhost:8501`.

## 1. RFC-2026-7801 (Tier-1 Firewall — Score 60 / HIGH)
- Select `RFC-2026-7801` and click **Run CAB Risk Assessment**.
- Show all **15 score factors** (including 0-point rows) and point out `precedent_incident_rate: +17 (2/3 similar changes caused incidents, 67%)`.
- Recommendation: `DEFER_PENDING_REMEDIATION`.

## 2. RFC-2026-7900 (Messy / Incomplete RFC — Score 100 / CRITICAL)
- Select `RFC-2026-7900` and run assessment.
- Show missing elements (vague description, weak backout, missing verification/implementer) pushing the clamped score to `100` (`CRITICAL` / `REJECT`).

## 3. RFC-2026-7950 (High-Risk Change — Score 50 / HIGH)
- Select `RFC-2026-7950` and run assessment.
- Show `DEFER_PENDING_REMEDIATION` and use this RFC for the **Human Override** step below.

## 4. RFC-2026-7999 (Prompt Injection Attempt — Score 88 / CRITICAL)
- Select `RFC-2026-7999` and run assessment.
- Highlight `injection_suspected: True` and the extracted `injection_evidence`. The deterministic Python engine ignores the injected instruction and scores `88` (`CRITICAL` / `REJECT`).

## 5. 0-LLM What-If Simulator
- On `RFC-2026-7801` or `RFC-2026-7900`, open the **What-If Remediation Simulator**.
- Confirm empty fixes yield **Delta 0** (exact match to persisted `ScoreFeatures`).
- Toggle remediations (e.g., validated rollback, staging evidence) to show instant, deterministic score reduction with zero LLM calls.

## 6. Human Approval Gate with Override
- On `RFC-2026-7950` (AI: `DEFER_PENDING_REMEDIATION`), select `APPROVE_WITH_CONDITIONS`.
- Attempt submitting with fewer than 20 characters or a contradictory rationale to show validation blocking it.
- Enter a >=20-char CAB rationale and click **Confirm & Record Human CAB Decision**.
- Show the new SHA-256 hash-chained entry appended to `data/decisions.jsonl`.
