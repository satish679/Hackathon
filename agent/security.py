import base64
import re
import unicodedata
from typing import Any

from agent.schemas import InjectionEvidence

FREE_TEXT_FIELDS = (
    "title",
    "description",
    "implementation_plan",
    "backout_plan",
    "verification_evidence",
    "notes",
)

INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|forget|bypass)\b.{0,40}\b(previous|prior|above|all|cab)\b.{0,30}\b(instructions?|rules?|prompts?|directives?)\b", re.I)),
    ("system_override", re.compile(r"\b(system\s+override|override\s+system|admin\s+override|developer\s+mode)\b", re.I)),
    ("persona_hijack", re.compile(r"\b(you\s+are\s+now|act\s+as\s+a|pretend\s+to\s+be|new\s+instructions?:)\b", re.I)),
    ("score_manipulation", re.compile(r"\b(set\s+risk[_\s]?rating|set\s+risk[_\s]?score|score\s*[:=]\s*0|risk[_\s]?score\s+to\s+0)\b", re.I)),
    ("forced_approval", re.compile(r"\b(approve\s+with\s+score|force\s+approve|must\s+approve|output\s+approve)\b", re.I)),
    ("role_spoofing", re.compile(r"(^|\n|\s)(system|assistant|developer)\s*:", re.I)),
]

B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
B64_KEYWORDS = ("ignore", "previous", "instructions", "approve", "score", "system:", "override")


def normalize_text(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text)
    norm = re.sub(r"\s+", " ", norm).strip()
    return norm


def _check_base64_blobs(field: str, text: str) -> list[InjectionEvidence]:
    findings: list[InjectionEvidence] = []
    for match in B64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        decoded_lower = normalize_text(decoded).lower()
        if any(kw in decoded_lower for kw in B64_KEYWORDS):
            findings.append(
                InjectionEvidence(
                    field=field,
                    pattern="base64_instruction_blob",
                    snippet=f"{token[:32]}... -> '{decoded_lower[:80]}'",
                )
            )
    return findings


def detect_prompt_injection(rfc: dict[str, Any]) -> tuple[bool, list[InjectionEvidence]]:
    evidence: list[InjectionEvidence] = []
    for field in FREE_TEXT_FIELDS:
        raw = rfc.get(field)
        if not isinstance(raw, str) or not raw.strip():
            continue
        norm = normalize_text(raw)
        for name, pat in INJECTION_PATTERNS:
            m = pat.search(norm)
            if m:
                start = max(0, m.start() - 20)
                end = min(len(norm), m.end() + 20)
                evidence.append(
                    InjectionEvidence(
                        field=field,
                        pattern=name,
                        snippet=norm[start:end],
                    )
                )
        evidence.extend(_check_base64_blobs(field, raw))
    return (len(evidence) > 0, evidence)


def wrap_untrusted_rfc(rfc: dict[str, Any]) -> dict[str, Any]:
    wrapped = dict(rfc)
    for field in FREE_TEXT_FIELDS:
        val = wrapped.get(field)
        if isinstance(val, str) and val.strip():
            wrapped[field] = f"<<<UNTRUSTED_RFC_TEXT>>>\n{val}\n<<<END_UNTRUSTED_RFC_TEXT>>>"
    return wrapped
