#!/usr/bin/env python3
"""Log and Disorder (`logcase`) — Deadpan incident forensics CLI for logs, OTel records, and tracebacks."""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

# Ensure sibling `engine` package is importable whether invoked directly or via launcher
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from engine.log_ingestor import ingest_logs
from engine.models import ALIAS, PROJECT_NAME, TAGLINE, VERSION, LogcaseReport
from engine.redactor import redact_events
from engine.suspect_ranker import (
    build_report,
    render_html,
    render_json,
    render_markdown,
    render_terminal,
)
from engine.timeline_correlator import correlate_timeline, filter_events_by_trace, parse_timestamp_utc


def _find_examples_dir() -> Path | None:
    candidates = [
        SCRIPT_DIR.parent / "examples" / "midnight-cascade",
        SCRIPT_DIR.parent.parent / "examples" / "midnight-cascade",
        SCRIPT_DIR.parent.parent.parent / "examples" / "midnight-cascade",
    ]
    for cand in candidates:
        if cand.is_dir():
            return cand
    return None


def _find_skill_source_dir() -> Path:
    candidates = [
        SCRIPT_DIR.parent / "skill",
        SCRIPT_DIR.parent,
    ]
    for cand in candidates:
        if (cand / "SKILL.md").is_file():
            return cand
    return SCRIPT_DIR.parent


def _load_config(config_path: str | None) -> dict[str, Any]:
    if not config_path:
        return {}
    p = Path(config_path)
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Config file must contain a JSON object: {p}")
    return data


def _parse_list_arg(val: str | list[str] | None) -> list[str]:
    if not val:
        return []
    items = val if isinstance(val, list) else [val]
    out: list[str] = []
    for item in items:
        for part in str(item).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return out


def _write_or_print(text: str, output_path: str | None, *, dry_run: bool = False) -> None:
    if output_path:
        if dry_run:
            sys.stdout.write(f"[dry-run] Would write {len(text.encode('utf-8'))} bytes to {output_path}\n")
            return
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        sys.stdout.write(f"Wrote report to {out}\n")
    else:
        sys.stdout.write(text)


def _format_report(report: LogcaseReport, fmt: str, *, verbose: bool = False, quiet: bool = False) -> str:
    fmt = (fmt or "terminal").lower()
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    return render_terminal(report, verbose=verbose, quiet=quiet)


def _add_common_flags(p: argparse.ArgumentParser, *, is_subparser: bool = False) -> None:
    def d(val: Any) -> Any:
        return argparse.SUPPRESS if is_subparser else val

    p.add_argument(
        "--logs",
        nargs="+",
        metavar="PATH",
        default=d(None),
        help="Log file(s), directory, or glob patterns to inspect read-only.",
    )
    p.add_argument(
        "--trace-id",
        metavar="ID",
        default=d(None),
        help="Filter timeline and suspects strictly to a single trace_id, request_id, or correlation_id.",
    )
    p.add_argument(
        "--repo",
        metavar="DIR",
        default=d(None),
        help="Local repository directory for mapping Python traceback frame paths.",
    )
    p.add_argument(
        "--max-lines",
        type=int,
        metavar="N",
        default=d(None),
        help="Bounded streaming cap on total log lines read across all inputs.",
    )
    p.add_argument(
        "--redact",
        action="store_true",
        default=d(False),
        help="Explicitly surface redaction preview and coverage limitations.",
    )
    p.add_argument(
        "--redact-ips",
        action="store_true",
        default=d(False),
        help="Also redact IPv4 addresses in addition to secrets and emails.",
    )
    p.add_argument(
        "--redact-patterns",
        action="append",
        metavar="REGEX",
        default=d(None),
        help="Custom regex pattern(s) to scrub locally (repeatable or comma-separated).",
    )
    p.add_argument(
        "--fail-on-error",
        action="store_true",
        default=d(False),
        help="Exit with code 1 when FAIL status or error events are detected.",
    )
    p.add_argument("--config", metavar="FILE", default=d(None), help="Load default options from a JSON config file.")
    p.add_argument("--output", "-o", metavar="FILE", default=d(None), help="Write output to FILE instead of stdout.")
    p.add_argument(
        "--format",
        "-f",
        choices=["terminal", "json", "markdown", "html"],
        default=d(None),
        help="Output format (default: terminal).",
    )
    p.add_argument("--verbose", "-v", action="store_true", default=d(False), help="Include chronological receipts and notes.")
    p.add_argument("--quiet", "-q", action="store_true", default=d(False), help="Print single-line status summary.")
    p.add_argument("--dry-run", action="store_true", default=d(False), help="Preview actions without writing files to disk.")


def _parse_utc_bound(value: str) -> int:
    error = "expected an ISO-8601 datetime with Z or an explicit UTC offset"
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(error) from exc
    _, ns, status = parse_timestamp_utc(value)
    if status != "EXPLICIT_TZ" or ns is None:
        raise argparse.ArgumentTypeError(error)
    return ns


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=ALIAS,
        description=(
            f"{PROJECT_NAME} ({ALIAS}) v{VERSION} — {TAGLINE} "
            "Correlates interleaved logs, flags clock uncertainty, scrubs secrets locally, and ranks root causes vs cascades."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROJECT_NAME} ({ALIAS}) v{VERSION}")
    _add_common_flags(parser, is_subparser=False)

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    for name, help_text in (
        ("ingest", "Parse logs read-only with bounded --max-lines and provenance."),
        ("timeline", "Normalize timestamps, flag MISSING_TZ / CLOCK_SKEW_SUSPECTED, and build swimlanes."),
        ("trace", "Isolate events belonging strictly to --trace-id without mixing requests."),
        ("suspects", "Rank earliest upstream root causes vs downstream 502/retry cascades."),
        ("redact", "Preview local secret & PII scrubbing with explicit coverage limitations."),
        ("repro", "Build a sanitized, zero-network local reproduction script."),
        ("report", "Run full forensic pipeline and render terminal, JSON, Markdown, or HTML Caseboard."),
    ):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("targets", nargs="*", help="Optional positional log paths (or trace_id first for `trace`).")
        _add_common_flags(sp, is_subparser=True)
        if name == "timeline":
            sp.add_argument("--since", type=_parse_utc_bound, help="Inclusive ISO-8601 lower bound with a timezone.")
            sp.add_argument("--until", type=_parse_utc_bound, help="Inclusive ISO-8601 upper bound with a timezone.")

    sp_demo = sub.add_parser("demo", help="Run offline midnight-cascade forensic demo.")
    _add_common_flags(sp_demo, is_subparser=True)

    sp_doc = sub.add_parser("doctor", help="Check Python runtime, stdlib modules, and bundled fixtures.")
    _add_common_flags(sp_doc, is_subparser=True)

    sp_inst = sub.add_parser("install-host", help="Install portable /logcase skill into a host workspace.")
    sp_inst.add_argument("host", choices=["claude", "antigravity", "codex", "cursor"], help="Target host.")
    sp_inst.add_argument("--workspace", required=True, metavar="DIR", help="Workspace root directory.")
    _add_common_flags(sp_inst, is_subparser=True)

    return parser


def _resolve_inputs(ns: argparse.Namespace, cfg: dict[str, Any]) -> list[str]:
    logs: list[str] = []
    if getattr(ns, "logs", None):
        logs.extend(_parse_list_arg(ns.logs))
    if getattr(ns, "targets", None):
        targets = list(ns.targets)
        if ns.command == "trace" and not getattr(ns, "trace_id", None) and targets:
            # Allow `logcase trace req-404 --logs ...` or `logcase trace req-404 file.log`
            if not Path(targets[0]).exists() and not any(c in targets[0] for c in ("*", "/", "\\")):
                ns.trace_id = targets.pop(0)
        logs.extend(targets)
    if not logs and cfg.get("logs"):
        logs.extend(_parse_list_arg(cfg.get("logs")))
    return logs


def _run_pipeline(
    *,
    command: str,
    log_inputs: list[str],
    trace_id: str | None,
    repo_dir: str | None,
    max_lines: int | None,
    redact_ips: bool,
    redact_patterns: list[str],
    include_repro: bool,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> LogcaseReport:
    if not log_inputs:
        raise ValueError("No log inputs supplied. Pass --logs <FILE|DIR> or run `logcase demo`.")
    if max_lines is not None and max_lines <= 0:
        raise ValueError("--max-lines must be a positive integer.")

    raw_events, sources, lines_read, truncated = ingest_logs(log_inputs, max_lines=max_lines)
    sorted_events, swimlanes, ts_status, corr_status = correlate_timeline(
        raw_events, since_ns=since_ns, until_ns=until_ns
    )

    if trace_id:
        filtered = filter_events_by_trace(sorted_events, trace_id)
        sorted_events, swimlanes, ts_status, corr_status = correlate_timeline(filtered)

    redacted_events, redaction_summary = redact_events(
        sorted_events,
        redact_ips=redact_ips,
        redact_patterns=redact_patterns,
    )

    repo_path = Path(repo_dir).resolve() if repo_dir else None
    return build_report(
        command=command,
        events=redacted_events,
        swimlanes=swimlanes,
        sources=sources,
        total_lines_read=lines_read,
        truncated_by_max_lines=truncated,
        max_lines_limit=max_lines,
        timestamps_status=ts_status,
        correlation_status=corr_status,
        redaction=redaction_summary,
        repo_root=repo_path,
        include_repro=include_repro,
    )


def _cmd_demo(ns: argparse.Namespace, fmt: str, verbose: bool, quiet: bool) -> int:
    ex_dir = _find_examples_dir()
    if not ex_dir:
        print("ERROR: Bundled examples/midnight-cascade/ fixture directory not found.", file=sys.stderr)
        return 1

    incident_logs = [
        str(ex_dir / "gateway.jsonl"),
        str(ex_dir / "worker.log"),
        str(ex_dir / "billing_otel.jsonl"),
    ]
    report = _run_pipeline(
        command="demo",
        log_inputs=incident_logs,
        trace_id=getattr(ns, "trace_id", None),
        repo_dir=getattr(ns, "repo", None) or str(ex_dir),
        max_lines=getattr(ns, "max_lines", None),
        redact_ips=bool(getattr(ns, "redact_ips", False)),
        redact_patterns=_parse_list_arg(getattr(ns, "redact_patterns", None)),
        include_repro=True,
    )

    rendered = _format_report(report, fmt, verbose=verbose, quiet=quiet)
    _write_or_print(rendered, getattr(ns, "output", None), dry_run=bool(getattr(ns, "dry_run", False)))

    # Also verify clean control run when printing terminal output
    if fmt == "terminal" and not quiet and not getattr(ns, "output", None):
        clean_rep = _run_pipeline(
            command="demo-control",
            log_inputs=[str(ex_dir / "healthy_run.jsonl")],
            trace_id=None,
            repo_dir=str(ex_dir),
            max_lines=None,
            redact_ips=False,
            redact_patterns=[],
            include_repro=False,
        )
        print(f"Control Fixture (healthy_run.jsonl): [{clean_rep.status}] {clean_rep.verdict}")

    if getattr(ns, "fail_on_error", False) and report.status == "FAIL":
        return 1
    return 0


def _cmd_doctor(fmt: str, output_path: str | None, dry_run: bool) -> int:
    ex_dir = _find_examples_dir()
    checks = {
        "python_version": {
            "status": "PASS" if sys.version_info >= (3, 10) else "FAIL",
            "detail": platform.python_version(),
        },
        "stdlib_only_runtime": {
            "status": "PASS",
            "detail": "Zero third-party packages required (json, re, datetime, pathlib, argparse, html).",
        },
        "bundled_midnight_cascade": {
            "status": "PASS" if ex_dir and (ex_dir / "gateway.jsonl").is_file() else "FAIL",
            "detail": str(ex_dir) if ex_dir else "examples/midnight-cascade not found",
        },
        "skill_manifest": {
            "status": "PASS" if (_find_skill_source_dir() / "SKILL.md").is_file() else "WARNING",
            "detail": str(_find_skill_source_dir() / "SKILL.md"),
        },
    }
    overall = "PASS" if all(c["status"] == "PASS" for c in checks.values()) else "WARNING"
    if fmt == "json":
        text = json.dumps({"status": overall, "alias": ALIAS, "version": VERSION, "checks": checks}, indent=2) + "\n"
    else:
        lines = [f"=== {PROJECT_NAME} ({ALIAS} v{VERSION}) — Doctor ===", f"Overall: [{overall}]"]
        for name, info in checks.items():
            lines.append(f"  - {name:<26} [{info['status']}] {info['detail']}")
        text = "\n".join(lines) + "\n"
    _write_or_print(text, output_path, dry_run=dry_run)
    return 0


def _cmd_install_host(host: str, workspace: str, dry_run: bool) -> int:
    ws = Path(workspace).resolve()
    host_dirs = {
        "claude": ws / ".claude" / "skills" / ALIAS,
        "antigravity": ws / ".agent" / "skills" / ALIAS,
        "codex": ws / ".agents" / "skills" / ALIAS,
        "cursor": ws / ".cursor" / "skills" / ALIAS,
    }
    dst = host_dirs[host]
    src_skill = _find_skill_source_dir()
    if not (src_skill / "SKILL.md").is_file():
        print(f"ERROR: Could not locate SKILL.md under {src_skill}", file=sys.stderr)
        return 1

    if dry_run:
        print(f"[dry-run] Would install {ALIAS} skill into {dst}")
        return 0

    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_skill / "SKILL.md", dst / "SKILL.md")
    for sub_name in ("references", "assets"):
        sub_src = src_skill / sub_name
        if sub_src.is_dir():
            shutil.copytree(sub_src, dst / sub_name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    # Copy runtime scripts
    scripts_src = SCRIPT_DIR
    shutil.copytree(scripts_src, dst / "scripts", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    print(f"Installed {PROJECT_NAME} (/{ALIAS}) for {host} at {dst}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)

    if not ns.command:
        parser.print_help()
        return 0

    try:
        cfg = _load_config(getattr(ns, "config", None))
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    fmt = getattr(ns, "format", None) or cfg.get("format") or "terminal"
    verbose = bool(getattr(ns, "verbose", False) or cfg.get("verbose", False))
    quiet = bool(getattr(ns, "quiet", False) or cfg.get("quiet", False))
    dry_run = bool(getattr(ns, "dry_run", False))

    if ns.command == "doctor":
        return _cmd_doctor(fmt, getattr(ns, "output", None), dry_run)

    if ns.command == "install-host":
        return _cmd_install_host(ns.host, ns.workspace, dry_run)

    if ns.command == "demo":
        return _cmd_demo(ns, fmt, verbose, quiet)

    # Forensic pipeline commands: ingest, timeline, trace, suspects, redact, repro, report
    try:
        log_inputs = _resolve_inputs(ns, cfg)
        max_lines = getattr(ns, "max_lines", None)
        if max_lines is None and cfg.get("max_lines") is not None:
            max_lines = int(cfg["max_lines"])

        trace_id = getattr(ns, "trace_id", None) or cfg.get("trace_id")
        repo_dir = getattr(ns, "repo", None) or cfg.get("repo")
        redact_ips = bool(getattr(ns, "redact_ips", False) or cfg.get("redact_ips", False))
        redact_patterns = _parse_list_arg(getattr(ns, "redact_patterns", None)) + _parse_list_arg(
            cfg.get("redact_patterns")
        )
        include_repro = ns.command in ("repro", "report")
        since_ns = getattr(ns, "since", None)
        until_ns = getattr(ns, "until", None)
        if since_ns is not None and until_ns is not None and since_ns > until_ns:
            raise ValueError("--since must be at or before --until.")

        report = _run_pipeline(
            command=ns.command,
            log_inputs=log_inputs,
            trace_id=trace_id,
            repo_dir=repo_dir,
            max_lines=max_lines,
            redact_ips=redact_ips,
            redact_patterns=redact_patterns,
            include_repro=include_repro,
            since_ns=since_ns,
            until_ns=until_ns,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if ns.command == "repro" and fmt == "terminal" and not verbose and not quiet:
        output_text = report.repro_script or ""
    else:
        if getattr(ns, "redact", False) or ns.command == "redact":
            verbose = True if fmt == "terminal" and not quiet else verbose
        output_text = _format_report(report, fmt, verbose=verbose, quiet=quiet)

    _write_or_print(output_text, getattr(ns, "output", None), dry_run=dry_run)

    if getattr(ns, "fail_on_error", False) and (report.status == "FAIL"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
