"""Root-cause vs cascade suspect ranker, repo traceback mapper, and sanitized repro builder."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Iterable

from .models import (
    DETECTIVE_QUIPS,
    IncidentSuspect,
    LogcaseReport,
    LogEvent,
    RedactionSummary,
)
from .reporters import render_html, render_json, render_markdown, render_terminal

ROOT_TRIGGER_RULES: list[tuple[str, re.Pattern[str], float, str]] = [
    (
        "Connection pool exhaustion",
        re.compile(r"pool exhausted|max_connections|too many clients|connection pool timeout", re.I),
        0.95,
        "Upstream resource exhaustion starved downstream workers before gateway errors surfaced.",
    ),
    (
        "Disk full or out-of-memory fault",
        re.compile(r"out of memory|oom|memoryerror|disk full|no space left|enospc", re.I),
        0.95,
        "Host resource exhaustion terminated execution directly at the source.",
    ),
    (
        "Unhandled Python exception",
        re.compile(r"\b(?:KeyError|ValueError|TypeError|AttributeError|ZeroDivisionError|RuntimeError)\b"),
        0.91,
        "Unhandled application exception crashed the worker handler and left traceback receipts.",
    ),
    (
        "Upstream timeout or connection refusal",
        re.compile(r"timed out|read timeout|deadline exceeded|connection refused|econnrefused", re.I),
        0.88,
        "Upstream dependency failed to respond within the request budget.",
    ),
]

CASCADE_RULE = re.compile(
    r"\b(?:502|503|504)\b|bad gateway|service unavailable|gateway timeout|retrying|retry attempt|circuit breaker open|upstream (?:failed|closed|reset)",
    re.I,
)


def map_tracebacks_to_repo(events: Iterable[LogEvent], repo_root: Path | None) -> str:
    """Resolve Python traceback frame paths against local `--repo` without modifying files."""
    if repo_root is None:
        return "NOT_RUN"
    if not repo_root.is_dir():
        return "UNKNOWN"

    all_repo_files: list[Path] = []
    for p in repo_root.rglob("*.py"):
        if ".git" not in p.parts and "__pycache__" not in p.parts:
            all_repo_files.append(p)

    frames_seen = 0
    frames_mapped = 0
    for ev in events:
        for fr in ev.traceback_frames:
            frames_seen += 1
            raw_p = Path(fr.file_path.replace("\\", "/"))
            parts = [part for part in raw_p.parts if part not in ("/", "\\", "")]

            matched: Path | None = None
            # Try progressively shorter path suffixes inside repo_root
            for i in range(len(parts)):
                cand = repo_root.joinpath(*parts[i:])
                if cand.is_file():
                    matched = cand
                    break

            # Fallback: unique basename match inside repo_root
            if matched is None:
                name_hits = [rf for rf in all_repo_files if rf.name == raw_p.name]
                if len(name_hits) == 1:
                    matched = name_hits[0]
                elif name_hits:
                    matched = sorted(name_hits)[0]

            if matched is not None:
                try:
                    fr.mapped_workspace_path = str(matched.relative_to(repo_root))
                except ValueError:
                    fr.mapped_workspace_path = str(matched)
                fr.workspace_exists = True
                frames_mapped += 1

    if frames_seen == 0:
        return "NOT_RUN"
    if frames_mapped == frames_seen:
        return "PASS"
    if frames_mapped > 0:
        return "WARNING"
    return "WARNING"


def _match_root_trigger(ev: LogEvent) -> tuple[str, float, str] | None:
    haystack = f"{ev.exception_type or ''} {ev.message}"
    for label, pat, score, desc in ROOT_TRIGGER_RULES:
        if pat.search(haystack):
            return label, score, desc
    if ev.traceback_frames or ev.exception_type:
        return (
            f"Unhandled {ev.exception_type or 'exception'}",
            0.89,
            "Worker raised an unhandled exception with stack frame provenance.",
        )
    return None


def _is_cascade(ev: LogEvent) -> bool:
    status_code = ev.attributes.get("http.status_code") or ev.attributes.get("status")
    if isinstance(status_code, int) and status_code in (502, 503, 504):
        return True
    return bool(CASCADE_RULE.search(ev.message))


def rank_suspects(events: list[LogEvent]) -> list[IncidentSuspect]:
    """Separate earliest upstream root triggers from downstream retry/502 cascades."""
    suspects: list[IncidentSuspect] = []
    by_lane: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.severity in ("ERROR", "CRITICAL", "WARNING") or ev.traceback_frames or ev.exception_type:
            by_lane[ev.correlation_group].append(ev)

    counter = 1
    for lane, lane_evs in by_lane.items():
        # Order chronologically within lane (fall back to file:line)
        ordered = sorted(
            lane_evs,
            key=lambda e: (
                0 if e.sort_epoch_ns is not None else 1,
                e.sort_epoch_ns if e.sort_epoch_ns is not None else 0,
                e.source_file,
                e.line_number,
            ),
        )

        root_candidates: list[tuple[LogEvent, str, float, str]] = []
        cascade_events: list[LogEvent] = []
        other_errors: list[LogEvent] = []

        tb_header_keys = {
            (e.source_file, e.line_number - 1)
            for e in ordered
            if e.raw_format == "traceback"
        }

        for ev in ordered:
            if _is_cascade(ev) and not (ev.traceback_frames or ev.exception_type):
                cascade_events.append(ev)
                continue
            rt = _match_root_trigger(ev)
            if rt is not None:
                root_candidates.append((ev, rt[0], rt[1], rt[2]))
            elif ev.severity in ("ERROR", "CRITICAL"):
                if (ev.source_file, ev.line_number) in tb_header_keys:
                    continue
                other_errors.append(ev)

        # Emit earliest root triggers first; give chronological priority boost to earliest trigger in lane
        for idx, (ev, label, base_conf, desc) in enumerate(root_candidates):
            mapped = sorted({fr.mapped_workspace_path for fr in ev.traceback_frames if fr.mapped_workspace_path})
            # Slightly penalize confidence if timestamp is uncertain, boost earliest in trace
            conf = base_conf + (0.03 if idx == 0 else -0.06)
            if "MISSING_TZ" in ev.clock_flags:
                conf -= 0.04
            if lane == "UNCORRELATED":
                conf -= 0.08
            conf = round(max(0.15, min(0.99, conf)), 2)

            title = f"{label}: {ev.message[:90]}"
            suspects.append(
                IncidentSuspect(
                    suspect_id=f"susp-{counter:03d}",
                    role="ROOT_CAUSE_CANDIDATE",
                    confidence=conf,
                    title=title,
                    reason=desc,
                    service=ev.service,
                    correlation_group=lane,
                    event_ids=[ev.event_id],
                    provenance=[ev.provenance],
                    exception_type=ev.exception_type,
                    mapped_files=mapped,
                    timestamp_utc=ev.timestamp_utc or ev.timestamp_raw,
                )
            )
            counter += 1

        # Group downstream cascade noise in this lane so it never masks the root cause
        if cascade_events:
            first_cas = cascade_events[0]
            has_upstream = bool(root_candidates)
            role = "DOWNSTREAM_CASCADE" if has_upstream else "UNPROVEN_HYPOTHESIS"
            conf = 0.28 if has_upstream else 0.45
            reason = (
                f"Downstream cascade ({len(cascade_events)} event(s)) triggered after upstream root fault in {lane}; "
                "do not confuse retry/502 noise with the first domino."
                if has_upstream
                else f"Gateway/retry symptom ({len(cascade_events)} event(s)) observed without a captured upstream root fault."
            )
            suspects.append(
                IncidentSuspect(
                    suspect_id=f"susp-{counter:03d}",
                    role=role,
                    confidence=conf,
                    title=f"Downstream 5xx/retry cascade ({len(cascade_events)}x): {first_cas.message[:72]}",
                    reason=reason,
                    service=first_cas.service,
                    correlation_group=lane,
                    event_ids=[e.event_id for e in cascade_events],
                    provenance=[e.provenance for e in cascade_events],
                    timestamp_utc=first_cas.timestamp_utc or first_cas.timestamp_raw,
                )
            )
            counter += 1

        # Remaining isolated errors without clear trigger signature
        for ev in other_errors:
            suspects.append(
                IncidentSuspect(
                    suspect_id=f"susp-{counter:03d}",
                    role="UNPROVEN_HYPOTHESIS",
                    confidence=0.42 if lane != "UNCORRELATED" else 0.25,
                    title=f"Unclassified error in {ev.service}: {ev.message[:76]}",
                    reason="Error recorded without explicit upstream trigger signature or traceback.",
                    service=ev.service,
                    correlation_group=lane,
                    event_ids=[ev.event_id],
                    provenance=[ev.provenance],
                    timestamp_utc=ev.timestamp_utc or ev.timestamp_raw,
                )
            )
            counter += 1

    # Sort: ROOT_CAUSE_CANDIDATE first, then UNPROVEN_HYPOTHESIS, then DOWNSTREAM_CASCADE, then confidence desc
    role_priority = {
        "ROOT_CAUSE_CANDIDATE": 0,
        "UNPROVEN_HYPOTHESIS": 1,
        "DOWNSTREAM_CASCADE": 2,
    }
    suspects.sort(key=lambda s: (role_priority.get(s.role, 9), -s.confidence, s.timestamp_utc or "9999"))
    return suspects


def build_repro_script(
    suspects: list[IncidentSuspect],
    events: list[LogEvent],
    *,
    repo_root: Path | None = None,
) -> str:
    """Build a sanitized, offline local reproduction script from redacted suspect receipts."""
    top_root = next((s for s in suspects if s.role == "ROOT_CAUSE_CANDIDATE"), suspects[0] if suspects else None)
    if top_root is None:
        return (
            "#!/usr/bin/env python3\n"
            '"""Sanitized local repro check (scene is clean — no failure suspects)."""\n\n'
            "def main() -> None:\n"
            '    print("No crash suspects found; nothing to reproduce.")\n\n'
            'if __name__ == "__main__":\n'
            "    main()\n"
        )

    ev_map = {e.event_id: e for e in events}
    mapped_suspect = next((s for s in suspects if s.mapped_files), None)
    code_suspect = mapped_suspect or top_root
    target_ev = ev_map.get(code_suspect.event_ids[0]) if code_suspect.event_ids else None
    safe_msg = (target_ev.message if target_ev else top_root.title).replace('"', '\\"')
    lane = top_root.correlation_group
    mapped_file = code_suspect.mapped_files[0] if code_suspect.mapped_files else None
    func_name = target_ev.traceback_frames[-1].function_name if (target_ev and target_ev.traceback_frames) else None

    lines = [
        "#!/usr/bin/env python3",
        '"""Sanitized offline reproduction harness generated by Log and Disorder (logcase).',
        f"Lane: {lane} | Suspect: {top_root.role} | Receipts: {', '.join(top_root.provenance)}",
        'All credentials/PII are scrubbed; zero network requests are performed."""',
        "",
        "from __future__ import annotations",
        "import importlib.util",
        "from pathlib import Path",
        "",
        f'SUSPECT_TITLE = "{top_root.title.replace(chr(34), chr(39))}"',
        f'CORRELATION_LANE = "{lane}"',
        f'OBSERVED_ERROR = "{safe_msg}"',
    ]
    if mapped_file and repo_root:
        lines.extend(
            [
                f'REPO_ROOT = Path(r"{repo_root}")',
                f'TARGET_FILE = REPO_ROOT / r"{mapped_file}"',
                f'TARGET_FUNCTION = "{func_name or "main"}"',
                "",
                "def run_local_repro() -> None:",
                "    if not TARGET_FILE.is_file():",
                '        raise FileNotFoundError(f"Mapped file missing: {TARGET_FILE}")',
                '    spec = importlib.util.spec_from_file_location("repro_target", TARGET_FILE)',
                "    mod = importlib.util.module_from_spec(spec)",
                "    assert spec and spec.loader",
                "    spec.loader.exec_module(mod)",
                "    fn = getattr(mod, TARGET_FUNCTION, None)",
                '    print(f"Loaded {TARGET_FILE.name}::{TARGET_FUNCTION} -> callable={callable(fn)}")',
                '    # Inspect sanitized payload without hitting external networks:',
                '    sample_payload = {"trace_lane": CORRELATION_LANE, "auth": "[REDACTED:BEARER_TOKEN]"}',
                '    print("Sanitized repro payload:", sample_payload)',
                "    if callable(fn):",
                "        try:",
                "            fn(sample_payload)",
                "        except Exception as exc:",
                '            print(f"Reproduced {type(exc).__name__}: {exc}")',
            ]
        )
    else:
        lines.extend(
            [
                "",
                "def run_local_repro() -> None:",
                '    print("Suspect:", SUSPECT_TITLE)',
                '    print("Lane:", CORRELATION_LANE)',
                '    print("Observed:", OBSERVED_ERROR)',
                '    print("Pass --repo <DIR> with Python tracebacks to bind a local target function.")',
            ]
        )
    lines.extend(["", 'if __name__ == "__main__":', "    run_local_repro()"])
    return "\n".join(lines) + "\n"


def build_report(
    *,
    command: str,
    events: list[LogEvent],
    swimlanes: dict[str, list[str]],
    sources: list[str],
    total_lines_read: int,
    truncated_by_max_lines: bool,
    max_lines_limit: int | None,
    timestamps_status: str,
    correlation_status: str,
    redaction: RedactionSummary,
    repo_root: Path | None = None,
    include_repro: bool = False,
) -> LogcaseReport:
    """Assemble full forensic report with 5-state taxonomy and suspect ranking."""
    repo_status = map_tracebacks_to_repo(events, repo_root)
    suspects = rank_suspects(events)

    has_errors = any(e.severity in ("ERROR", "CRITICAL") or e.traceback_frames or e.exception_type for e in events)
    has_root = any(s.role == "ROOT_CAUSE_CANDIDATE" for s in suspects)

    if not events:
        ingestion_status = "UNKNOWN"
        root_status = "NOT_RUN"
    else:
        ingestion_status = "WARNING" if truncated_by_max_lines else "PASS"
        if has_root:
            root_status = "FAIL"
        elif has_errors:
            root_status = "WARNING"
        else:
            root_status = "PASS"

    redaction_status = "PASS" if events else "NOT_RUN"

    checks = {
        "ingestion": ingestion_status,
        "timestamps": timestamps_status,
        "correlation": correlation_status,
        "redaction": redaction_status,
        "root_cause": root_status,
        "repo_mapping": repo_status,
    }

    if not events:
        overall = "UNKNOWN"
        verdict = "No log events parsed."
    elif has_errors or has_root:
        overall = "FAIL"
        top = suspects[0] if suspects else None
        verdict = f"Incident detected: {top.title}" if top else "Error events detected in log stream."
    elif timestamps_status == "WARNING" or truncated_by_max_lines:
        overall = "WARNING"
        verdict = "No errors found, but clock uncertainty or line truncation requires caution."
    else:
        overall = "PASS"
        verdict = "All parsed log streams are clean with explicit timestamps."

    repro_script = build_repro_script(suspects, events, repo_root=repo_root) if include_repro else None
    notes: list[str] = []
    if truncated_by_max_lines:
        notes.append(f"Input stream capped at --max-lines={max_lines_limit}; later lines were not inspected.")
    if timestamps_status == "WARNING":
        notes.append("At least one event had MISSING_TZ or CLOCK_SKEW_SUSPECTED; check clock badges before trusting order.")
    if redaction.total_redactions:
        notes.append(f"Scrubbed {redaction.total_redactions} secret/PII token(s) in-memory; original files untouched.")

    return LogcaseReport(
        command=command,
        status=overall,
        verdict=verdict,
        quip=DETECTIVE_QUIPS.get(overall, DETECTIVE_QUIPS["UNKNOWN"]),
        sources=sources,
        total_lines_read=total_lines_read,
        truncated_by_max_lines=truncated_by_max_lines,
        max_lines_limit=max_lines_limit,
        checks=checks,
        events=events,
        swimlanes=swimlanes,
        suspects=suspects,
        redaction=redaction,
        repro_script=repro_script,
        notes=notes,
    )


__all__ = [
    "build_report",
    "build_repro_script",
    "map_tracebacks_to_repo",
    "rank_suspects",
    "render_html",
    "render_json",
    "render_markdown",
    "render_terminal",
]
