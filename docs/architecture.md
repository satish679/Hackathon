# Architecture Overview — CAB Change Risk Assessment Agent

## 1. System Components & Connections
- **Frontend (`app/streamlit_app.py`, `app/simulator_ui.py`):** Streamlit ITSM workspace on `http://localhost:8501`. Displays RFC details, CMDB context, 15-factor risk breakdown, zero-LLM Remediation Simulator / Live CMDB What-If, Human-in-the-Loop approval gate, and tamper-evident audit log.
- **Agent Backend (`main.py`, `agent/`):** Hosted via `azd ai agent run` on `http://localhost:8088/responses`. Orchestrates read-only tool calls, deterministic scoring, and structured advisory dossier generation.
- **Deterministic Risk Engine (`agent/scoring.py`, `agent/features.py`):** Computes all 15 risk factors (including `0`-point factors and `n/N` precedent evidence) in Python—100% repeatable, zero LLM arithmetic.
- **Security & Governance (`agent/security.py`, `agent/audit.py`, `agent/observability.py`):** Prompt-injection & base64 defense, advisory-language guardrails, SHA-256 hash-chained human decision audit log, exponential-backoff retries, and recursive secret/PII redaction in `runs/<run_id>.json`.
- **Local Synthetic Data (`data/`):** Synthetic RFC queue (`rfcs.json`), CMDB CIs (`cis.json`), historical changes (`changes.json`), incidents (`incidents.json`), and PIRs (`pirs.json`).

## 2. Agent Workflow
1. User selects an RFC in Streamlit and clicks **Run CAB Risk Assessment**.
2. Agent backend receives the untrusted RFC payload and runs prompt-injection / base64 screening (`agent/security.py`).
3. Agent calls read-only tools (`get_ci_context`, `search_precedents` hybrid BM25 + dense vector RRF) within a strict tool-call cap.
4. `agent/scoring.py` computes the deterministic 0–100 score, rating (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), recommendation, and all 15 `ScoreFactor` entries.
5. LLM synthesizes the advisory narrative and CAB checklist citing only verified precedent IDs; output validators enforce advisory-only language.
6. Streamlit renders the dossier and passes the exact persisted `ScoreFeatures` to `agent/simulator.py` for instant 0-LLM remediation & CMDB what-if simulation.
7. Human CAB Chair reviews the staged `PENDING_HUMAN_APPROVAL` payload and records a final decision (overrides require a 20+ character rationale), appended to the SHA-256 hash-chained audit log.

## 3. Models, Tools & External Services
- **LLM / Embeddings:** OpenAI chat & embedding models configured via environment variables in `.env` (never hardcoded).
- **Read-Only Agent Tools:** `get_ci_context`, `search_precedents`, `propose_decision` (stages mock payload only; never writes to external ITSM systems).
- **External Services:** OpenAI API (for agent reasoning and hybrid precedent embeddings). No external databases or write-enabled ITSM endpoints are called.
