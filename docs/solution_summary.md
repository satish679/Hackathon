# Solution Summary — Change-Risk Analysis Agent (Team 02 / Use Case 14)

## Problem
Change Advisory Boards (CAB) review high volumes of RFCs manually, leading to inconsistent risk scoring, missed historical incident patterns, and rubber-stamped approvals.

## Solution
A hybrid **Deterministic Python Risk Engine + Read-Only Advisory LLM Agent**:
- **Deterministic 15-Factor Scoring (`agent/features.py`, `agent/scoring.py`):** Computes a reproducible 0–100 risk score, rating (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), and recommendation directly from CMDB (`cis.json`), historical changes (`changes.json`), and incidents (`incidents.json`).
- **Persisted `ScoreFeatures` & 0-LLM Simulator (`agent/simulator.py`):** Exact features are persisted on `CABAssessment` so the UI what-if simulator guarantees delta `0` on empty fixes and monotonic remediation drops.
- **Prompt-Injection Defense:** Detects instruction-like payloads in RFC text (`injection_suspected=True`) without allowing the LLM to alter numeric scores.
- **Human-in-the-Loop Audit Gate (`agent/audit.py`):** Read-only agent tools cannot write approvals. Every human decision requires a typed >=20-character rationale, blocks contradictory rationales, and writes to a SHA-256 hash-chained `data/decisions.jsonl`.
