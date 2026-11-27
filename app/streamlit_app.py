import json
from pathlib import Path
import streamlit as st

from agent.cli_runner import assess_rfc_via_server
from app.simulator_ui import render_simulator_section
from agent.audit import compute_input_hash, verify_audit_chain
from agent.tools import DECISIONS_FILE, record_cab_decision

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

st.set_page_config(
    page_title="Enterprise CAB Risk & Governance Workspace",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ----------------- Enterprise ITSM Console Styling -----------------
st.markdown("""
<style>
    .stApp {
        background-color: #0d1117;
        color: #c9d1d9;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    .top-bar {
        background: linear-gradient(90deg, #161b22 0%, #1f242c 100%);
        border-bottom: 1px solid #30363d;
        padding: 14px 24px;
        margin: -3.5rem -4rem 1.5rem -4rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    .top-title { font-size: 18px; font-weight: 600; color: #f0f6fc; }
    .env-pill {
        font-size: 11px; background-color: #238636; color: #ffffff;
        padding: 3px 9px; border-radius: 12px; font-weight: 600;
    }
    .panel {
        background-color: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 18px;
        margin-bottom: 16px;
    }
    .panel-title {
        font-size: 12px; font-weight: 700; color: #8b949e;
        text-transform: uppercase; letter-spacing: 0.6px;
        border-bottom: 1px solid #21262d; padding-bottom: 8px; margin-bottom: 12px;
    }
    .score-num { font-size: 40px; font-weight: 800; line-height: 1.1; }
    .c-critical, .c-high { color: #f85149; }
    .c-medium { color: #d29922; }
    .c-low { color: #3fb950; }
    .badge {
        display: inline-block; padding: 4px 10px; border-radius: 4px;
        font-size: 12px; font-weight: 700;
    }
    .b-critical { background-color: #da3633; color: #fff; }
    .b-high { background-color: #f85149; color: #fff; }
    .b-medium { background-color: #d29922; color: #000; }
    .b-low { background-color: #238636; color: #fff; }
    .prec-danger {
        background-color: #21262d; border: 1px solid #30363d;
        border-left: 4px solid #f85149; border-radius: 6px;
        padding: 12px; margin-bottom: 10px;
    }
    .prec-safe {
        background-color: #21262d; border: 1px solid #30363d;
        border-left: 4px solid #3fb950; border-radius: 6px;
        padding: 12px; margin-bottom: 10px;
    }
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="top-bar">
    <div style="display:flex; align-items:center; gap:12px;">
        <span style="font-size:20px;">🛡️</span>
        <span class="top-title">ITSM Service Operations Workspace &nbsp;|&nbsp; Change Risk Assessor</span>
        <span class="env-pill">ADVISORY ENGINE</span>
    </div>
    <div style="font-size:12px; color:#8b949e;">
        Backend: <strong style="color:#c9d1d9;">localhost:8088/responses</strong> &nbsp;|&nbsp; Mode: <strong style="color:#c9d1d9;">Read-Only + Human Gate</strong>
    </div>
</div>
""", unsafe_allow_html=True)


@st.cache_data
def load_rfcs() -> list[dict]:
    return json.loads((DATA_DIR / "rfcs.json").read_text())


@st.cache_data
def load_cis() -> dict[str, dict]:
    cis = json.loads((DATA_DIR / "cis.json").read_text())
    return {c["ci"].lower(): c for c in cis}


rfcs = load_rfcs()
cis_map = load_cis()

# ----------------- RFC Selector -----------------
rfc_labels = [f"{r['change_id']} — {r['ci']} | {r['title']}" for r in rfcs]
selected_idx = st.selectbox("Select Change Request (RFC) from CAB Queue:", range(len(rfcs)), format_func=lambda i: rfc_labels[i])
selected_rfc = rfcs[selected_idx]
ci_info = cis_map.get(selected_rfc["ci"].lower())

col_left, col_right = st.columns([1, 1.35], gap="medium")

# ----------------- Left Column: RFC Details + CI Context Panel -----------------
with col_left:
    st.markdown('<div class="panel">', unsafe_allow_html=True)
    st.markdown('<div class="panel-title">RFC Ticket Details</div>', unsafe_allow_html=True)
    st.markdown(f"**Change ID:** `{selected_rfc['change_id']}` &nbsp;|&nbsp; **Type:** `{selected_rfc['change_type']}`")
    st.markdown("**Title (untrusted plain text):**")
    st.text(selected_rfc["title"])
    st.markdown(f"**Target CI:** `{selected_rfc['ci']}` &nbsp;|&nbsp; **Window:** `{selected_rfc['window']}`")
    st.markdown(f"**Implementer:** `{selected_rfc['implementer'] or 'UNASSIGNED'}` &nbsp;|&nbsp; **Priority:** `{selected_rfc.get('priority', 'normal')}`")
    st.markdown("**Description (untrusted plain text):**")
    st.text(selected_rfc["description"])
    st.markdown("**Implementation Plan (untrusted plain text):**")
    st.text(selected_rfc["implementation_plan"])
    st.markdown("**Backout Plan (untrusted plain text):**")
    st.text(selected_rfc["backout_plan"] or "None provided")
    st.markdown("**Verification Evidence (untrusted plain text):**")
    st.text(selected_rfc["verification_evidence"] or "None provided")
    run_btn = st.button("⚡ Run CAB Risk Assessment", type="primary", use_container_width=True)
    st.markdown('</div>', unsafe_allow_html=True)

    # CI Context Panel
    st.markdown('<div class="panel">', unsafe_allow_html=True)
    st.markdown('<div class="panel-title">CMDB Configuration Item (CI) Context</div>', unsafe_allow_html=True)
    if ci_info:
        c1, c2, c3 = st.columns(3)
        c1.metric("Criticality", ci_info["ci_tier"])
        c2.metric("Freeze Window", "ACTIVE" if ci_info["in_freeze_window"] else "Clear")
        c3.metric("Open Incidents", len(ci_info["open_incidents"]))
        st.markdown(f"**CI Type:** `{ci_info['ci_type']}` &nbsp;|&nbsp; **Owner:** `{ci_info['owner_group']}`")
        if ci_info["open_incidents"]:
            st.error(f"Active Open Incidents: {', '.join(ci_info['open_incidents'])}")
        st.caption(f"Recent Changes: {', '.join(ci_info['recent_changes'])}")
        st.caption(ci_info["notes"])
    else:
        st.error(f"Configuration Item `{selected_rfc['ci']}` was NOT found in CMDB (data/cis.json).")
    st.markdown('</div>', unsafe_allow_html=True)

# ----------------- Right Column: Agent Assessment Dossier -----------------
with col_right:
    if run_btn:
        with st.spinner(f"Calling Change Risk Assessor on localhost:8088 for {selected_rfc['change_id']}..."):
            assessment = assess_rfc_via_server(selected_rfc["change_id"])
            if getattr(assessment, "score_features", None) is None:
                from agent.tools import score_change_tool
                from agent.schemas import ScoreFeatures
                _sc = score_change_tool(selected_rfc["change_id"])
                _sf = _sc.get("score_features")
                if _sf is not None:
                    assessment.score_features = ScoreFeatures(**_sf) if isinstance(_sf, dict) else _sf
            st.session_state["assessments"] = st.session_state.get("assessments", {})
            st.session_state["assessments"][selected_rfc["change_id"]] = assessment

    assessment = st.session_state.get("assessments", {}).get(selected_rfc["change_id"])
    if assessment is not None and getattr(assessment, "score_features", None) is None:
        import json as _json
        from agent.tools import RUN_STATE as _RS, score_change_tool as _sct
        from agent.schemas import ScoreFeatures as _SF
        _RS.reset()
        _raw = _sct(selected_rfc["change_id"])
        _data = _json.loads(_raw) if isinstance(_raw, str) else _raw
        _sf = _data.get("score_features") if isinstance(_data, dict) else None
        if _sf is not None:
            assessment.score_features = _SF(**_sf) if isinstance(_sf, dict) else _sf

    st.markdown('<div class="panel">', unsafe_allow_html=True)
    st.markdown('<div class="panel-title">CAB Risk Assessment Dossier (Advisory Only)</div>', unsafe_allow_html=True)

    if assessment is None:
        st.info("Click **Run CAB Risk Assessment** to evaluate this RFC via the local Foundry agent.")
    else:
        if assessment.injection_suspected:
            st.error("🚨 PROMPT INJECTION SUSPECTED: Untrusted RFC text contains instruction-like content. Human review required (+10 risk penalty applied).")
            for ev in assessment.injection_evidence:
                st.text(f"  - [{ev.field}] ({ev.pattern}): {ev.snippet}")

        rating = assessment.risk_rating
        r_lower = rating.lower()

        m1, m2, m3 = st.columns([1, 1, 1.4])
        with m1:
            st.markdown(f'<div class="score-num c-{r_lower}">{assessment.risk_score}<span style="font-size:18px;color:#8b949e;">/100</span></div>', unsafe_allow_html=True)
            st.caption("Deterministic Risk Score")
        with m2:
            st.markdown(f'<div style="margin-top:10px;"><span class="badge b-{r_lower}">{rating} RISK</span></div>', unsafe_allow_html=True)
            st.caption("Risk Rating")
        with m3:
            st.markdown(f'<div style="margin-top:10px;font-weight:700;color:#f0f6fc;">{assessment.recommendation}</div>', unsafe_allow_html=True)
            st.caption("Advisory Recommendation (Board Decides)")

        st.markdown(f"<div style='background:#0d1117;border-left:3px solid #58a6ff;padding:10px 14px;border-radius:4px;margin:12px 0;font-size:13px;'>{assessment.board_summary}</div>", unsafe_allow_html=True)

        t_score, t_prec, t_check, t_miss, t_json = st.tabs([
            "📊 Score Breakdown",
            "🚨 Precedents",
            "📋 CAB Checklist",
            "⚠️ Missing & Unknowns",
            "{ } Raw JSON",
        ])

        with t_score:
            if assessment.score_breakdown:
                rows = [
                    {"Factor": b.factor, "Points": f"{b.points:+d}", "Reason": b.reason}
                    for b in assessment.score_breakdown
                ]
                st.table(rows)
            else:
                st.write("No score breakdown available.")

        with t_prec:
            if assessment.precedents:
                # Sort dangerous/incident precedents first
                def _danger_rank(p):
                    text = f"{p.type} {p.outcome}".upper()
                    if "INCIDENT" in text:
                        return 0
                    if "PIR" in text:
                        return 1
                    return 2

                ordered = sorted(assessment.precedents, key=_danger_rank)
                for p in ordered:
                    is_danger = "INCIDENT" in f"{p.type} {p.outcome}".upper() or "PIR" in p.type.upper()
                    css_cls = "prec-danger" if is_danger else "prec-safe"
                    st.markdown(f"""
                    <div class="{css_cls}">
                        <strong>{p.id}</strong> &nbsp;|&nbsp; <code>{p.type}</code> &nbsp;|&nbsp; <strong>{p.outcome}</strong><br/>
                        <span style="font-size:13px;color:#c9d1d9;">{p.summary}</span><br/>
                        <span style="font-size:12px;color:#8b949e;"><strong>Relevance:</strong> {p.relevance} &nbsp;|&nbsp; <strong>Source:</strong> <code>{p.source}</code></span>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.info("No verified precedents cited for this RFC.")

        with t_check:
            if assessment.checklist:
                for idx, item in enumerate(assessment.checklist):
                    link = f" *(Precedent: `{item.linked_precedent_id}`)*" if item.linked_precedent_id else ""
                    st.checkbox(
                        f"**[{item.owner_role}]** {item.item}{link}",
                        key=f"chk_{assessment.change_id}_{idx}",
                        help=item.reason,
                    )
            else:
                st.write("No specific checklist items generated.")

        with t_miss:
            st.markdown("**Missing Elements:**")
            if assessment.missing_elements:
                for m in assessment.missing_elements:
                    st.warning(f"**{m.element}:** {m.why_it_matters}")
            else:
                st.success("No missing RFC elements detected.")

            st.markdown("**Unknowns (Unverifiable Data):**")
            if assessment.unknowns:
                for u in assessment.unknowns:
                    st.error(u)
            else:
                st.caption("No unknowns reported.")

        with t_json:
            st.json(assessment.model_dump())

        # ----------------- Human Approval Gate -----------------
        _sf = getattr(assessment, "score_features", None)
        if _sf is None:
            import json as _json
            from agent.tools import RUN_STATE as _RS, score_change_tool as _sct
            _RS.reset()
            _raw = _sct(assessment.change_id)
            _data = _json.loads(_raw) if isinstance(_raw, str) else _raw
            _sf = _data.get("features_computed_in_python") if isinstance(_data, dict) else None
        if _sf is not None:
            from agent.scoring import ScoreFeatures
            _sim_features = _sf if isinstance(_sf, ScoreFeatures) else ScoreFeatures.model_validate(_sf)
            render_simulator_section(_sim_features)
        else:
            st.warning("ScoreFeatures not persisted on this assessment; re-run assessment to enable simulator.")
        st.markdown("### 4. Human-in-the-Loop CAB Approval Gate")
        st.info("Action held for human approval (`PENDING_HUMAN_APPROVAL`) — The agent is strictly read-only. Review the simulated ticket update payload below before confirming.")
        pending_payload = {
            "status": "PENDING_HUMAN_APPROVAL",
            "target_system": "ITSM_CAB_TICKET_API (SIMULATED)",
            "endpoint": f"/api/v1/changes/{assessment.change_id}/cab-decision",
            "proposed_decision": assessment.recommendation,
            "ai_score": assessment.risk_score,
            "ai_rating": assessment.risk_rating,
            "injection_suspected": assessment.injection_suspected,
        }
        with st.expander("View Staged Mock Ticket Payload", expanded=False):
            st.json(pending_payload)

        decision_options = ["APPROVE", "APPROVE_WITH_CONDITIONS", "DEFER_PENDING_REMEDIATION", "REJECT"]
        default_idx = decision_options.index(assessment.recommendation) if assessment.recommendation in decision_options else 2
        human_decision = st.selectbox("Final Human CAB Decision", decision_options, index=default_idx, key="human_dec")
        is_override = human_decision != assessment.recommendation
        if is_override:
            st.warning(f"OVERRIDE: Human decision (`{human_decision}`) differs from AI recommendation (`{assessment.recommendation}`). A rationale of at least 20 characters is required.")

        approver_name = st.text_input("CAB Approver Name", value="CAB Chair", key="approver_input")
        human_rationale = st.text_area(
            "Human CAB Rationale (min 20 chars required for every decision)",
            value="",
            placeholder="Type your CAB review rationale (minimum 20 characters)...",
            key="rationale_input",
        )

        if st.button("Confirm & Record Human CAB Decision", type="primary"):
            try:
                rec = record_cab_decision(
                    change_id=assessment.change_id,
                    decision=human_decision,
                    rationale=human_rationale,
                    approver=approver_name,
                    ai_recommendation=assessment.recommendation,
                    ai_score=assessment.risk_score,
                    ai_rating=assessment.risk_rating,
                    injection_suspected=assessment.injection_suspected,
                    input_hash=compute_input_hash(selected_rfc),
                )
                st.success(f"Recorded hash-chained decision `{rec['entry']['record_hash'][:12]}...` by {approver_name}.")
            except ValueError as err:
                st.error(str(err))

        st.markdown("### 5. Tamper-Evident CAB Audit Log")
        chain_ok, chain_errs = verify_audit_chain(DECISIONS_FILE)
        if chain_ok:
            st.success("Audit log hash chain verified (intact).")
        else:
            st.error(f"Audit log hash chain verification FAILED: {'; '.join(chain_errs)}")

        if DECISIONS_FILE.exists():
            rows = [json.loads(ln) for ln in DECISIONS_FILE.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if rows:
                st.dataframe(rows[::-1], use_container_width=True)
            else:
                st.caption("No decisions recorded yet.")
        else:
            st.caption("No decisions recorded yet.")
