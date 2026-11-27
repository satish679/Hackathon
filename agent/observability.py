import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar

T = TypeVar("T")

DEFAULT_RUNS_DIR = Path(__file__).resolve().parent.parent / "runs"

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sk-[A-Za-z0-9_\-]{12,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)Bearer\s+[A-Za-z0-9\._\-]{10,}"), "Bearer [REDACTED_TOKEN]"),
    (
        re.compile(r"(?i)(password|passwd|secret|api_key|token)\s*[:=]\s*['\"]?[^\s,'\"]+['\"]?"),
        r"\1=[REDACTED]",
    ),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
]

_SENSITIVE_KEYS = {"password", "passwd", "secret", "api_key", "apikey", "token", "authorization"}


def redact_secrets(data: Any) -> Any:
    """Recursively redact secrets and PII from strings, dicts, and lists without mutating input."""
    if isinstance(data, str):
        redacted = data
        for pattern, replacement in _SECRET_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted
    if isinstance(data, dict):
        out: dict[str, Any] = {}
        for k, v in data.items():
            if str(k).lower() in _SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(data, list):
        return [redact_secrets(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_secrets(item) for item in data)
    return data


def with_retry(
    fn: Callable[[], T],
    max_attempts: int = 3,
    base_delay_sec: float = 0.25,
    transient_exceptions: tuple[type[BaseException], ...] = (TimeoutError, ConnectionError),
    on_retry: Callable[[int, BaseException, float], None] | None = None,
) -> T:
    """Execute fn with exponential backoff on transient exceptions; fail fast on non-transient errors."""
    last_exc: BaseException | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return fn()
        except transient_exceptions as exc:
            last_exc = exc
            if attempt == max_attempts:
                raise
            delay = base_delay_sec * (2 ** (attempt - 1))
            if on_retry:
                on_retry(attempt, exc, delay)
            time.sleep(delay)
    assert last_exc is not None
    raise last_exc


class RunTracer:
    """Per-run isolated trace recorder that writes redacted JSON traces to runs/<run_id>.json."""

    def __init__(
        self,
        change_id: str | None = None,
        run_id: str | None = None,
        runs_dir: Path = DEFAULT_RUNS_DIR,
    ) -> None:
        self.run_id = run_id or str(uuid.uuid4())
        self.change_id = change_id
        self.runs_dir = runs_dir
        self.started_at = datetime.now(timezone.utc).isoformat()
        self._t0 = time.monotonic()
        self.events: list[dict[str, Any]] = []

    def record(self, event_type: str, payload: dict[str, Any] | None = None) -> None:
        self.events.append({
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": round((time.monotonic() - self._t0) * 1000, 2),
            "event_type": event_type,
            "payload": redact_secrets(payload or {}),
        })

    def flush(self, status: str = "COMPLETED", summary: dict[str, Any] | None = None) -> Path:
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        trace_path = self.runs_dir / f"{self.run_id}.json"
        doc = {
            "run_id": self.run_id,
            "change_id": self.change_id,
            "started_at_utc": self.started_at,
            "finished_at_utc": datetime.now(timezone.utc).isoformat(),
            "total_elapsed_ms": round((time.monotonic() - self._t0) * 1000, 2),
            "status": status,
            "summary": redact_secrets(summary or {}),
            "events": self.events,
        }
        trace_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        return trace_path