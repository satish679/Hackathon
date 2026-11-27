import streamlit as st
from agent.scoring import ScoreFeatures
from agent.simulator import get_remediation_status, simulate, suggest_remediation_plan


def _delta_badge_html(delta: int) -> str:
    if delta < 0:
        return f'<span style="background:#1b4721;color:#3fb950;padding:2px 8px;border-radius:12px;font-size:12px;font-weight:600;">{delta} pts</span>'
    if delta == 0:
        return '<span style="background:#30363d;color:#8b949e;padding:2px 8px;border-radius:12px;font-size:12px;font-weight:600;">no change</span>'
    return f'<span style="background:#490202;color:#f85149;padding:2px 8px;border-radius:12px;font-size:12px;font-weight:600;">+{delta} pts</span>'


def render_simulator_section(base_features: ScoreFeatures) -> None:
    """Render the deterministic simulator using the exact persisted ScoreFeatures object."""
    st.markdown("### 3B. Remediation Simulator & Live CMDB What-If")
    st.caption("Deterministic local simulation (0 LLM calls) using the exact ScoreFeatures from this assessment.")

    statuses = get_remediation_status(base_features)
    selected_fixes: list[str] = []

    tab_rem, tab_cmdb = st.tabs(["Remediation Fixes", "Live CMDB What-If"])
    with tab_rem:
        cols = st.columns(2)
        for idx, item in enumerate(statuses):
            with cols[idx % 2]:
                label = item["label"] if item["applicable"] else f"{item['label']} ({item['na_reason']})"
                checked = st.checkbox(
                    label,
                    value=False,
                    disabled=not item["applicable"],
                    key=f"sim_fix_{item['key']}",
                )
                if checked and item["applicable"]:
                    selected_fixes.append(item["key"])

    with tab_cmdb:
        c1, c2, c3 = st.columns(3)
        tiers = ["Tier-1", "Tier-2", "Tier-3"]
        with c1:
            whatif_tier = st.selectbox(
                "Simulated CI Business Tier",
                tiers,
                index=tiers.index(base_features.ci_tier),
                key="whatif_tier",
            )
        with c2:
            whatif_open = st.slider(
                "Open CI Incidents", 0, 5, int(base_features.open_incident_count), key="whatif_open"
            )
        with c3:
            whatif_freeze = st.checkbox(
                "Force Freeze Window ON", value=bool(base_features.in_freeze_window), key="whatif_freeze"
            )

    cmdb_overrides: dict = {}
    if whatif_tier != base_features.ci_tier:
        cmdb_overrides["ci_tier"] = whatif_tier
    if whatif_open != base_features.open_incident_count:
        cmdb_overrides["open_incident_count"] = whatif_open
    if whatif_freeze != base_features.in_freeze_window and "exit_freeze_window" not in selected_fixes:
        cmdb_overrides["in_freeze_window"] = whatif_freeze

    sim_out = simulate(base_features, fixes=selected_fixes, cmdb_overrides=cmdb_overrides)

    m1, m2, m3 = st.columns(3)
    with m1:
        st.markdown(
            f"<div style='font-size:13px;color:#8b949e;'>Simulated Risk Score</div>"
            f"<div style='font-size:28px;font-weight:700;'>{sim_out['after_score']}/100 {_delta_badge_html(sim_out['score_delta'])}</div>",
            unsafe_allow_html=True,
        )
    m2.metric("Simulated Rating", sim_out["after_rating"])
    m3.metric("Simulated Recommendation", sim_out["after_recommendation"])

    if sim_out["factor_diff"]:
        with st.expander("Per-Factor Before / After Breakdown", expanded=bool(selected_fixes or cmdb_overrides)):
            st.dataframe(sim_out["factor_diff"], use_container_width=True, hide_index=True)

    top_fixes = suggest_remediation_plan(base_features)
    with st.expander("Highest-Impact Single Remediations", expanded=False):
        if top_fixes:
            for item in top_fixes:
                st.markdown(
                    f"- **{item['label']}** — saves **`-{item['points_saved']} pts`** "
                    f"(New score: `{item['after_score']}/100`, Rating: `{item['after_rating']}`, `{item['after_recommendation']}`)"
                )
        else:
            st.caption("All applicable remediations are already satisfied.")