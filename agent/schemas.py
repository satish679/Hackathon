from typing import Any
from typing import Literal, Optional
from pydantic import BaseModel, Field


class ScoreFeatures(BaseModel):
    ci_tier: Literal["Tier-1", "Tier-2", "Tier-3"]
    change_type: str
    precedent_incident_rate: float = Field(ge=0.0, le=1.0)
    precedent_incident_count: int = Field(default=0, ge=0)
    precedent_total_count: int = Field(default=0, ge=0)
    same_ci_incident_last_90d: bool
    open_incident_count: int = Field(ge=0)
    in_freeze_window: bool
    backout_quality: Literal["none", "vague", "specific"]
    description_vague: bool
    window_has_time: bool
    has_verification_evidence: bool
    has_implementer: bool
    rollback_validated: bool
    passed_staging_evidence: bool = False
    priority: Literal["normal", "standard", "emergency"] = "normal"
    injection_suspected: bool = False


class ScoreFactor(BaseModel):
    factor: str
    points: int
    reason: str


class ScoreResult(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    risk_rating: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    recommendation: Literal[
        "APPROVE",
        "APPROVE_WITH_CONDITIONS",
        "DEFER_PENDING_REMEDIATION",
        "REJECT",
    ]
    score_breakdown: list[ScoreFactor]


class InjectionEvidence(BaseModel):
    field: str
    pattern: str
    snippet: str


class MissingElement(BaseModel):
    element: str
    why_it_matters: str


class PrecedentRef(BaseModel):
    id: str
    type: str
    outcome: str
    summary: str
    relevance: str
    source: str


class ChecklistItem(BaseModel):
    item: str
    owner_role: str
    reason: str
    linked_precedent_id: Optional[str] = None


class CABAssessment(BaseModel):
    change_id: str
    risk_rating: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    risk_score: int = Field(ge=0, le=100)
    score_breakdown: list[ScoreFactor]
    missing_elements: list[MissingElement]
    precedents: list[PrecedentRef]
    checklist: list[ChecklistItem]
    recommendation: Literal[
        "APPROVE",
        "APPROVE_WITH_CONDITIONS",
        "DEFER_PENDING_REMEDIATION",
        "REJECT",
    ]
    board_summary: str
    unknowns: list[str]
    injection_suspected: bool = False
    injection_evidence: list[InjectionEvidence] = Field(default_factory=list)
    score_features: dict[str, Any] | None = None
    advisory_only: Literal[True] = True
