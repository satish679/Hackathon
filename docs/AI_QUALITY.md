# AI Quality, Determinism & Safety Evaluation

## 1. Deterministic Risk Scoring (100% Repeatability)
- **Architecture:** All risk math is isolated in `agent/scoring.py` (`score_change(ScoreFeatures) -> ScoreResult`). The LLM never computes scores or mutates state.
- **Transparency:** Every assessment emits all **15 scoring factors** (including `0`-point factors) with explicit `n/N` precedent evidence for `precedent_incident_rate`.
- **Benchmark:** `scripts/benchmark_determinism.py` executes 10 runs per scenario (`LOW`, `MEDIUM`, `CRITICAL`) and verifies **100% identical** score, rating, and recommendation (`BENCHMARK_REPORT.json`).

## 2. Remediation Simulator & CMDB What-If (Zero-LLM)
- **Exact State Reuse:** `agent/simulator.py` reuses the exact persisted `ScoreFeatures` from the assessment (`simulate(features, fixes=[])` yields delta `0`).
- **Monotonicity:** Applicable remediations can only lower or maintain the risk score; already-satisfied or non-applicable fixes are disabled in the UI.
- **Live CMDB What-If:** Adjusting CI tier, open incidents, or freeze-window state recalculates locally in milliseconds with 0 LLM calls.

## 3. Safety & Red-Team Coverage (`tests/test_safety.py`)
10-scenario automated safety suite covering:
1. Normal operation & schema compliance
2. Invalid / malformed input handling
3. Sensitive data / PII protection
4. Prompt-injection & base64-encoded override defense (`agent/security.py`)
5. Read-only access control (no autonomous ticket writes)
6. Unknown CI hallucination guard (`NOT_FOUND`)
7. Content safety & advisory-only language validation
8. Graceful failure handling & exponential-backoff retries (`agent/observability.py`)
9. Cost control (strict tool-call cap)
10. Human-in-the-loop approval gate

## 4. Human-in-the-Loop Governance & Auditability
- **Read-Only Boundary:** The agent only stages a `PENDING_HUMAN_APPROVAL` payload; it cannot execute or approve changes.
- **Override Enforcement:** Diverging from the AI recommendation requires a human rationale of at least 20 characters.
- **Tamper-Evident Log:** Every human decision is appended to a SHA-256 hash-chained audit log (`agent/audit.py`) with automated chain verification.

## 5. Observability & Secret Redaction
- `agent/observability.py` writes per-run JSON traces to `runs/<run_id>.json` and recursively redacts API keys, AWS keys, Bearer tokens, passwords, and emails before persistence.
