"""Data models and 5-state taxonomy for Log and Disorder (`logcase`)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

PROJECT_NAME = "Log and Disorder"
PROJECT_SLUG = "log-and-disorder"
ALIAS = "logcase"
VERSION = "0.1.0"
TAGLINE = "Every crash has a story. Read the receipts."

STATUS_VALUES = ("PASS", "FAIL", "WARNING", "NOT_RUN", "UNKNOWN")
SUSPECT_ROLES = ("ROOT_CAUSE_CANDIDATE", "DOWNSTREAM_CASCADE", "UNPROVEN_HYPOTHESIS")

DETECTIVE_QUIPS = {
    "PASS": "Scene is quiet. Every request clocked in, clocked out, and left no bodies in STDERR.",
    "FAIL": "In the runtime justice system, cascades get loud while the first domino slips out the back.",
    "WARNING": "The timestamps have shifty alibis. Do not trust chronological order without timezone proof.",
    "NOT_RUN": "Case file opened, forensic lab not yet dispatched.",
    "UNKNOWN": "No readable receipts on the table. Either the log is empty or somebody shredded the evidence.",
}


@dataclass
class TracebackFrame:
    """Single stack frame parsed from a multi-line Python traceback."""

    file_path: str
    line_number: int
    function_name: str
    code_line: str = ""
    mapped_workspace_path: str | None = None
    workspace_exists: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LogEvent:
    """Normalized log record with strict provenance and clock-uncertainty flags."""

    event_id: str
    source_file: str
    line_number: int
    raw_format: str
    timestamp_raw: str | None
    timestamp_utc: str | None
    sort_epoch_ns: int | None
    tz_status: str
    severity: str
    severity_num: int
    service: str
    trace_id: str | None = None
    span_id: str | None = None
    request_id: str | None = None
    correlation_id: str | None = None
    correlation_group: str = "UNCORRELATED"
    message: str = ""
    redacted_message: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    traceback_frames: list[TracebackFrame] = field(default_factory=list)
    exception_type: str | None = None
    exception_message: str | None = None
    clock_flags: list[str] = field(default_factory=list)

    @property
    def provenance(self) -> str:
        return f"{self.source_file}:{self.line_number}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = self.provenance
        return d


@dataclass
class IncidentSuspect:
    """Ranked hypothesis separating earliest root triggers from downstream cascades."""

    suspect_id: str
    role: str
    confidence: float
    title: str
    reason: str
    service: str
    correlation_group: str
    event_ids: list[str] = field(default_factory=list)
    provenance: list[str] = field(default_factory=list)
    exception_type: str | None = None
    mapped_files: list[str] = field(default_factory=list)
    timestamp_utc: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RedactionSummary:
    """Local-first secret & PII redaction audit with explicit coverage caveats."""

    total_redactions: int = 0
    counts_by_category: dict[str, int] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    ips_redacted: bool = False
    custom_patterns_count: int = 0
    coverage_limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LogcaseReport:
    """Complete forensic caseboard report across ingestion, timeline, redaction, and suspects."""

    command: str
    status: str
    verdict: str
    quip: str
    sources: list[str] = field(default_factory=list)
    total_lines_read: int = 0
    truncated_by_max_lines: bool = False
    max_lines_limit: int | None = None
    checks: dict[str, str] = field(default_factory=dict)
    events: list[LogEvent] = field(default_factory=list)
    swimlanes: dict[str, list[str]] = field(default_factory=dict)
    suspects: list[IncidentSuspect] = field(default_factory=list)
    redaction: RedactionSummary = field(default_factory=RedactionSummary)
    repro_script: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "command": self.command,
            "status": self.status,
            "verdict": self.verdict,
            "quip": self.quip,
            "sources": self.sources,
            "total_lines_read": self.total_lines_read,
            "truncated_by_max_lines": self.truncated_by_max_lines,
            "max_lines_limit": self.max_lines_limit,
            "checks": self.checks,
            "events": [e.to_dict() for e in self.events],
            "swimlanes": self.swimlanes,
            "suspects": [s.to_dict() for s in self.suspects],
            "redaction": self.redaction.to_dict(),
            "repro_script": self.repro_script,
            "notes": self.notes,
        }
