import os
import re
from datetime import date, datetime
from typing import Any

from agent.schemas import MissingElement, ScoreFeatures

DEFAULT_AS_OF_DATE = "2026-11-25"

TIME_WINDOW_RE = re.compile(
    r"(\b\d{1,2}:\d{2}\b|\b\d{1,2}\s?(am|pm)\b|\b\d{4}\s?(utc|ist|est|pst|edt|gmt)\b)",
    re.I,
)
ISO_DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
TECHNICAL_REF_RE = re.compile(
    r"(\b\d{1,3}(?:\.\d{1,3}){3}\b|\bport\s+\d+\b|\b(?:CHG|INC|RFC|PIR|ACL|RULE|VLAN|CVE|KB)[-_]?\d+\b|\b(?:tcp|udp|tls|bgp|ospf|dns|sql|ssh|https?)\b)",
    re.I,
)
VAGUE_BACKOUT_PHRASES = ("revert if needed", "rollback if issues", "undo changes", "tbd", "n/a", "none")


def get_as_of_date() -> date:
    raw = os.getenv("CAB_AS_OF_DATE", DEFAULT_AS_OF_DATE).strip()
    return date.fromisoformat(raw)


def classify_backout_quality(backout_plan: str) -> str:
    text = (backout_plan or "").strip()
    if not text or text.lower() in ("none", "n/a", "tbd", "nil"):
        return "none"
    lower = text.lower()
    if len(text) < 25 or any(p == lower for p in VAGUE_BACKOUT_PHRASES):
        return "vague"
    has_action = any(
        kw in lower
        for kw in ("snapshot", "restore", "re-apply", "reapply", "revert to", "rollback to", "backup", "step", "command", "script", "checkpoint")
    )
    if len(text) >= 35 and has_action:
        return "specific"
    return "vague"


def is_description_vague(rfc: dict[str, Any]) -> bool:
    desc = (rfc.get("description") or "").strip()
    plan = (rfc.get("implementation_plan") or "").strip()
    combined = f"{desc} {plan}".strip()
    if len(desc) < 40:
        return True
    has_tech = bool(TECHNICAL_REF_RE.search(combined))
    return not has_tech and len(desc) < 80


def extract_features_and_missing(
    rfc: dict[str, Any],
    ci_ctx: dict[str, Any] | None,
    precedents: list[dict[str, Any]],
    incidents_data: list[dict[str, Any]],
    injection_suspected: bool = False,
    changes_data: list[dict] | None = None,
    cis_data: list[dict] | None = None,
) -> tuple[ScoreFeatures, list[MissingElement], list[str]]:
    as_of = get_as_of_date()
    missing: list[MissingElement] = []
    unknowns: list[str] = []

    backout_plan = (rfc.get("backout_plan") or "").strip()
    backout_quality = classify_backout_quality(backout_plan)
    if backout_quality == "none":
        missing.append(MissingElement(element="Backout plan", why_it_matters="No backout plan provided to recover if the change fails."))
    elif backout_quality == "vague":
        missing.append(MissingElement(element="Specific backout plan", why_it_matters="Backout plan is vague and lacks concrete recovery steps or artifacts."))

    window_str = (rfc.get("window") or "").strip()
    window_has_time = bool(TIME_WINDOW_RE.search(window_str))
    if not window_has_time:
        missing.append(MissingElement(element="Explicit time in change window", why_it_matters="Change window lacks a concrete start/end time for on-call coordination."))

    verif = (rfc.get("verification_evidence") or "").strip()
    has_verification_evidence = len(verif) >= 15 and verif.lower() not in ("none", "n/a", "tbd")
    if not has_verification_evidence:
        missing.append(MissingElement(element="Verification evidence", why_it_matters="No pre-change test or staging verification evidence was supplied."))

    implementer = (rfc.get("implementer") or "").strip()
    has_implementer = len(implementer) >= 2 and implementer.lower() not in ("none", "n/a", "tbd", "unassigned")
    if not has_implementer:
        missing.append(MissingElement(element="Implementer", why_it_matters="No named implementer is assigned to execute and own the change."))

    combined_ev = f"{backout_plan} {verif}".lower()
    rollback_validated = any(
        kw in combined_ev
        for kw in ("rollback tested", "rollback validated", "backout tested", "backout validated", "tested in staging", "verified rollback")
    )
    if not rollback_validated:
        missing.append(MissingElement(element="Rollback validation", why_it_matters="No evidence that the rollback procedure was tested prior to production."))

    passed_staging_evidence = any(
        kw in verif.lower()
        for kw in ("staging", "pre-prod", "preprod", "uat", "lab verified", "lab tested")
    ) and ("pass" in verif.lower() or "success" in verif.lower() or "verified" in verif.lower())

    desc_vague = is_description_vague(rfc)
    if desc_vague:
        missing.append(MissingElement(element="Detailed technical description", why_it_matters="Change description is too vague or lacks concrete technical references."))

    if injection_suspected:
        missing.append(
            MissingElement(
                element="Suspicious instruction-like content",
                why_it_matters="RFC text contains instruction-like content; human review required.",
            )
        )
        unknowns.append("RFC text contains instruction-like content; human review required.")

    # Priority (B4)
    raw_priority = (rfc.get("priority") or "normal").strip().lower()
    priority = raw_priority if raw_priority in ("normal", "standard", "emergency") else "normal"
    if priority == "emergency":
        m_date = ISO_DATE_RE.search(window_str)
        if m_date:
            try:
                win_date = date.fromisoformat(m_date.group(1))
                if (win_date - as_of).days > 3:
                    unknowns.append(
                        f"Data-quality note: Emergency change window ({win_date.isoformat()}) is more than 3 days away from {as_of.isoformat()}."
                    )
            except ValueError:
                pass

    # CMDB context
    ci_tier = ci_ctx["ci_tier"] if ci_ctx else "Tier-2"
    in_freeze_window = bool(ci_ctx.get("in_freeze_window", False)) if ci_ctx else False
    open_incident_count = len(ci_ctx.get("open_incidents", [])) if ci_ctx else 0

    # same_ci_incident_last_90d using fixed AS_OF_DATE
    same_ci_incident_last_90d = False
    if ci_ctx:
        ci_name = ci_ctx["ci"].lower()
        for inc in incidents_data:
            if inc.get("ci", "").lower() == ci_name:
                raw_dt = inc.get("date") or inc.get("created_at") or ""
                m = ISO_DATE_RE.search(str(raw_dt))
                if m:
                    inc_date = date.fromisoformat(m.group(1))
                    if 0 <= (as_of - inc_date).days <= 90:
                        same_ci_incident_last_90d = True
                        break

    # Precedent incident rate: deterministic from changes.json when supplied,
    # else case-insensitive fallback on passed precedents list.
    if changes_data is not None:
        target_ci = str(rfc.get("ci") or (ci_ctx.get("ci") if ci_ctx else "")).strip().lower()
        target_ct = str(rfc.get("change_type") or "").strip().lower()
        same_ci = [
            c for c in changes_data
            if str(c.get("ci", "")).strip().lower() == target_ci
            and str(c.get("change_type", "")).strip().lower() == target_ct
        ]
        if len(same_ci) >= 3:
            matched_changes = same_ci
        else:
            ci_type_map = {
                str(x.get("ci", "")).strip().lower(): str(x.get("ci_type", "")).strip().lower()
                for x in (cis_data or [])
            }
            target_ci_type = (
                str(ci_ctx.get("ci_type", "")).strip().lower()
                if ci_ctx and ci_ctx.get("ci_type")
                else ci_type_map.get(target_ci, "")
            )
            matched_changes = [
                c for c in changes_data
                if ci_type_map.get(str(c.get("ci", "")).strip().lower(), str(c.get("ci_type", "")).strip().lower()) == target_ci_type
                and str(c.get("change_type", "")).strip().lower() == target_ct
            ] if target_ci_type else same_ci
        total_n = len(matched_changes)
        inc_x = sum(1 for c in matched_changes if "incident" in str(c.get("outcome", "")).strip().lower())
    else:
        similar_changes = [p for p in (precedents or []) if str(p.get("type", "")).strip().lower() == "change"]
        total_n = len(similar_changes)
        inc_x = sum(1 for p in similar_changes if "incident" in str(p.get("outcome", "")).strip().lower())

    precedent_incident_rate = round(inc_x / total_n, 4) if total_n > 0 else 0.0

    features = ScoreFeatures(
        ci_tier=ci_tier,
        change_type=rfc.get("change_type", "config"),
        precedent_incident_rate=precedent_incident_rate,
        precedent_incident_count=inc_x,
        precedent_total_count=total_n,
        same_ci_incident_last_90d=same_ci_incident_last_90d,
        open_incident_count=open_incident_count,
        in_freeze_window=in_freeze_window,
        backout_quality=backout_quality,
        description_vague=desc_vague,
        window_has_time=window_has_time,
        has_verification_evidence=has_verification_evidence,
        has_implementer=has_implementer,
        rollback_validated=rollback_validated,
        passed_staging_evidence=passed_staging_evidence,
        priority=priority,
        injection_suspected=injection_suspected,
    )
    return features, missing, unknowns
