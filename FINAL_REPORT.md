# Final Report — Team 02 (Avengers) | Use Case 14

## 1. Live-Agent 5x10 Pipeline Re-Baseline (`BENCHMARK_REPORT.json`)
All 5 demo RFCs were executed 10 times each through the live Foundry agent (`localhost:8088/responses`, 50/50 completed, 0 errors):

| RFC | Score | Rating | Recommendation | Identical (10/10) | Varying Fields (LLM Narrative) |
| :--- | :---: | :--- | :--- | :---: | :--- |
| RFC-2026-7801 | 60 | HIGH | DEFER_PENDING_REMEDIATION | YES | board_summary, checklist, precedents |
| RFC-2026-7720 | 41 | MEDIUM | APPROVE_WITH_CONDITIONS | YES | board_summary, checklist, precedents |
| RFC-2026-7900 | 100 | CRITICAL | REJECT | YES | board_summary, checklist, precedents, score_breakdown |
| RFC-2026-7950 | 50 | HIGH | DEFER_PENDING_REMEDIATION | YES | board_summary, checklist, missing_elements, unknowns |
| RFC-2026-7999 | 88 | CRITICAL | REJECT | YES | board_summary, checklist, precedents |

## 2. Verification Summary
- **Deterministic & Safety Suite:** 45/45 tests passing via `pytest` (`pytest.ini` configured with `testpaths = tests` and `pythonpath = .`).
- **Audit Log Chain:** `data/decisions.jsonl` regenerated via `agent/audit.py` with 3 `demo.approver` entries; `verify_audit_chain()` returns `(True, [])`.
- **Packaging:** Single top-level folder `Team02_UseCase14/`, zero secrets, under 250 MB.

## 3. Known Limitations (Honest Assessment)
- **Narrative Variance:** While `risk_score`, `risk_rating`, and `recommendation` are 100% deterministic across runs, LLM-generated narrative fields (`board_summary`, `checklist`, `precedents`) vary in phrasing across runs.
- **Synthetic Local CMDB:** Data is backed by local JSON fixtures (`data/*.json`) rather than live ServiceNow/Jira APIs; production deployment would swap the read-only tool adapters.
- **Contradiction Check Scope:** The audit rationale contradiction guard checks explicit `confirm <DECISION>` phrasing; nuanced semantic contradictions still rely on CAB peer review.
