# Change-Risk Analysis Agent

## 1. Team and Use Case
- **Team Number:** 02
- **Team Name:** Avengers
- **Members:** Ashish Singh, Mohd Zaki, Satish Sundaram
- **Use Case Number:** 14
- **Use Case Title:** Change-Risk Analysis Agent

## 2. Problem Statement
Change Advisory Boards (CABs) review dozens of high-stakes production RFCs under tight timelines, often relying on manual cross-checks across CMDB records, historical incidents, and freeze calendars. Inconsistent human scoring leads to missed risks, preventable P1 outages, and rubber-stamped approvals—while naive LLM-only scoring introduces non-determinism, hallucinations, and prompt-injection vulnerabilities. Our agent solves this by combining read-only hybrid precedent retrieval with a 100% deterministic 15-factor risk scoring engine, a zero-LLM remediation simulator, and a tamper-evident human approval gate.

## 3. Solution Overview
The Change-Risk Analysis Agent provides an interactive Streamlit ITSM workspace (`http://localhost:8501`) backed by a read-only agent service (`http://localhost:8088`). A CAB reviewer selects an RFC from the queue and runs an assessment to receive a deterministic 0–100 risk score, risk rating (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), advisory recommendation, full 15-factor breakdown with `n/N` precedent evidence, and a grounded CAB checklist. Reviewers can then test fixes or CMDB what-if scenarios in real time with zero LLM calls via the Remediation Simulator before recording a final human decision into a SHA-256 hash-chained audit log.

## 4. Agentic Design
- **Orchestrator & Runtime (`main.py`, `agent/`):** Hosted via `azd ai agent run` on `http://localhost:8088/responses`. Enforces a strict tool-call cap and read-only boundary.
- **Security Layer (`agent/security.py`):** Screens untrusted RFC text for prompt-injection patterns and base64-encoded overrides before and after synthesis, and enforces advisory-only output language.
- **Read-Only Tools (`agent/tools.py`):**
  - `get_ci_context`: Fetches target CI tier, freeze-window status, and open incidents from synthetic CMDB data (`data/cis.json`).
  - `search_precedents`: Hybrid BM25 + dense vector RRF search across historical changes and incidents (`data/changes.json`, `data/incidents.json`), ordered incident-first with strict `ci_type` filtering.
  - `propose_cab_decision`: Stages a mock `PENDING_HUMAN_APPROVAL` ticket payload only (never writes to external ITSM systems).
- **Deterministic Scoring & Simulation (`agent/scoring.py`, `agent/simulator.py`):** Computes all 15 risk factors in Python (100% repeatable across runs) and reuses the exact persisted `ScoreFeatures` for monotonic, zero-LLM what-if simulations.
- **Governance & Observability (`agent/audit.py`, `agent/observability.py`):** Enforces a 20-character rationale for human overrides, appends decisions to a SHA-256 hash-chained audit log, retries transient errors with exponential backoff, and writes secret-redacted per-run traces to `runs/<run_id>.json`.
- **OpenAI Models Used:** `gpt-4.1-mini` (configurable via `OPENAI_MODEL` in `.env`) for synthesis/tool orchestration and OpenAI embeddings for hybrid precedent retrieval.

## 5. Prerequisites
- **Python:** 3.11+ (tested on Python 3.13)
- **Azure Developer CLI (`azd`):** Required for `azd ai agent run`
- **PowerShell:** Windows PowerShell 5.1+ or PowerShell 7+ (for `run.ps1`)
- **OpenAI API Key:** Supplied via `.env` at runtime

## 6. Setup Steps
1. Unzip `Team02_UseCase14_Final.zip` and open a terminal inside the extracted `Team02_UseCase14` folder.
2. Copy the environment template to `.env`:
   `Copy-Item .env.example .env`
3. Open `.env` and replace `your_assigned_api_key_here` with your `OPENAI_API_KEY`.
4. *(Optional — `run.ps1` handles this automatically)* Create a virtual environment and install dependencies:
   `python -m venv .venv`
   `.\.venv\Scripts\pip.exe install -r requirements.txt`

## 7. How to Run
From the project root (`Team02_UseCase14`), run the single Windows startup command:
`.\run.ps1`
- **Agent Backend:** `http://localhost:8088/responses`
- **Streamlit UI:** `http://localhost:8501`

## 8. How to Test
1. **Live UI Smoke Test (Sample Input):**
   - Open `http://localhost:8501`, select **`RFC-2026-7801`** (`FW-EDGE-01` firewall policy push), and click **Run CAB Risk Assessment**.
   - **Expected Output:** Deterministic risk score, `MEDIUM` risk rating, `APPROVE_WITH_CONDITIONS` advisory recommendation, all 15 scoring factors rendered (including `0`-point factors and `n/N` precedent evidence), and verified `FW-EDGE-01` precedents (`CHG-9011`, `CHG-9038`, `INC-9038`).
   - Toggle a fix in **3B. Remediation Simulator & Live CMDB What-If** to verify instant 0-LLM score recalculation with a green `-N pts` badge, then test an override in **4. Human-in-the-Loop CAB Approval Gate** (blocked under 20 chars, recorded into the verified SHA-256 audit chain at 20+ chars).
2. **Automated Test Suite & Determinism Benchmark:**
   - `$env:PYTHONPATH="."`
   - `.\.venv\Scripts\pytest.exe -v tests/test_scoring.py tests/test_phase_b.py tests/test_phase_c.py tests/test_phase_d.py tests/test_phase_e.py tests/test_safety.py`
   - `.\.venv\Scripts\python.exe scripts/benchmark_determinism.py`
   - **Expected Output:** All 39 automated tests pass and all benchmark scenarios print `[PASS (100%)]`.

## 9. Known Limitations
- **Synthetic ITSM & CMDB Data:** All RFCs, CIs, historical changes, incidents, and PIRs in `data/` are synthetic sample datasets; no live ServiceNow or production CMDB API is connected.
- **Read-Only Ticket Staging:** `propose_cab_decision` stages a mock `PENDING_HUMAN_APPROVAL` payload rather than writing to an external ticketing system.
- **Local Audit Storage:** The SHA-256 hash-chained audit log and redacted per-run traces (`runs/`) are persisted locally on disk rather than in an external database.