"""Bounded streaming log ingestor for JSONL, OpenTelemetry LogRecords, syslog/uvicorn/nginx, and Python tracebacks."""

from __future__ import annotations

import glob
import json
import re
from pathlib import Path
from typing import Any, Iterable

from .models import LogEvent, TracebackFrame

SUPPORTED_EXTENSIONS = {".log", ".jsonl", ".ndjson", ".txt", ".json"}

SEVERITY_MAP = {
    "TRACE": ("DEBUG", 5),
    "DEBUG": ("DEBUG", 10),
    "INFO": ("INFO", 20),
    "NOTICE": ("INFO", 22),
    "WARN": ("WARNING", 30),
    "WARNING": ("WARNING", 30),
    "ERR": ("ERROR", 40),
    "ERROR": ("ERROR", 40),
    "CRITICAL": ("CRITICAL", 50),
    "FATAL": ("CRITICAL", 50),
    "PANIC": ("CRITICAL", 50),
    "ALERT": ("CRITICAL", 50),
    "EMERG": ("CRITICAL", 50),
}

# Regexes for plain-text formats and inline correlation IDs
RE_ISO_PREFIX = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<rest>.*)$"
)
RE_SYSLOG_PREFIX = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[\d+\])?:\s*(?P<rest>.*)$"
)
RE_NGINX_ACCESS = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<req>[^"]+)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)(?P<rest>.*)$'
)
RE_NGINX_ERROR = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<lvl>[a-z]+)\]\s+\d+#\d+:\s*(?:\*\d+\s+)?(?P<rest>.*)$"
)
RE_UVICORN_PLAIN = re.compile(
    r"^(?P<lvl>TRACE|DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL):\s+(?P<rest>.*)$"
)
RE_PY_LOGGING = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s*(?:-\s*(?P<svc>.+?)\s*-\s*)?(?:\[?(?P<lvl>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)\]?)\s*[-:]?\s*(?P<rest>.*)$"
)
RE_TRACEBACK_START = re.compile(r"(?:^|\s)Traceback \(most recent call last\):\s*$")
RE_FRAME = re.compile(r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<func>.+)$')
RE_EXCEPTION_LINE = re.compile(r"^(?P<exc>[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Exit|Interrupt|Failure|Timeout))(?::\s*(?P<msg>.*))?$")

RE_INLINE_KV = {
    "trace_id": re.compile(r"(?:trace_id|traceId|trace)=([A-Za-z0-9._:-]+)"),
    "span_id": re.compile(r"(?:span_id|spanId|span)=([A-Za-z0-9._:-]+)"),
    "request_id": re.compile(r"(?:request_id|requestId|req_id|req)=([A-Za-z0-9._:-]+)"),
    "correlation_id": re.compile(r"(?:correlation_id|correlationId|corr_id)=([A-Za-z0-9._:-]+)"),
}
RE_BRACKET_REQ = re.compile(r"\[(req-[A-Za-z0-9_-]+|trace-[A-Za-z0-9_-]+|corr-[A-Za-z0-9_-]+)\]")
RE_HTTP_STATUS = re.compile(r"\bHTTP/\d\.\d\"\s+(\d{3})\b|\bstatus[=:](\d{3})\b|\b(\d{3})\s+Bad Gateway\b", re.IGNORECASE)


def resolve_log_paths(inputs: Iterable[str | Path]) -> list[Path]:
    """Expand files, directories, and glob patterns into sorted unique readable file paths."""
    resolved: list[Path] = []
    seen: set[Path] = set()
    for raw in inputs:
        raw_str = str(raw).strip()
        if not raw_str:
            continue
        p = Path(raw_str)
        candidates: list[Path] = []
        if any(ch in raw_str for ch in ("*", "?", "[")):
            candidates = [Path(m) for m in sorted(glob.glob(raw_str, recursive=True))]
        elif p.is_dir():
            candidates = sorted(
                child for child in p.iterdir()
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTENSIONS
            )
        elif p.is_file():
            candidates = [p]
        else:
            raise FileNotFoundError(f"Log input not found: {raw_str}")

        for cand in candidates:
            rp = cand.resolve()
            if rp not in seen and rp.is_file():
                seen.add(rp)
                resolved.append(rp)
    return resolved


def normalize_severity(raw_sev: Any, sev_num: Any = None, message: str = "") -> tuple[str, int]:
    """Normalize text or OTel numeric severity into canonical 5-tier severity + numeric weight."""
    if raw_sev is not None:
        key = str(raw_sev).strip().upper()
        if key in SEVERITY_MAP:
            return SEVERITY_MAP[key]
        if key.startswith("WARN"):
            return ("WARNING", 30)
        if key.startswith("ERR"):
            return ("ERROR", 40)
        if key.startswith("FATAL") or key.startswith("CRIT"):
            return ("CRITICAL", 50)
    if sev_num is not None:
        try:
            num = int(sev_num)
            # OpenTelemetry SeverityNumber mapping: 1-4 TRACE, 5-8 DEBUG, 9-12 INFO, 13-16 WARN, 17-20 ERROR, 21-24 FATAL
            if num >= 21:
                return ("CRITICAL", 50)
            if num >= 17:
                return ("ERROR", 40)
            if num >= 13:
                return ("WARNING", 30)
            if num >= 9:
                return ("INFO", 20)
            return ("DEBUG", 10)
        except (TypeError, ValueError):
            pass

    msg_low = message.lower()
    if any(tok in msg_low for tok in ("traceback", "unhandled", "fatal", "panic", "oom")):
        return ("CRITICAL", 50)
    if any(tok in msg_low for tok in ("error", "exception", "timed out", "timeout", "refused", "failed", "502", "500", "503")):
        return ("ERROR", 40)
    if "warn" in msg_low or "retry" in msg_low:
        return ("WARNING", 30)
    return ("INFO", 20)


def _extract_inline_ids(text: str) -> dict[str, str | None]:
    ids: dict[str, str | None] = {
        "trace_id": None,
        "span_id": None,
        "request_id": None,
        "correlation_id": None,
    }
    for key, pat in RE_INLINE_KV.items():
        m = pat.search(text)
        if m:
            ids[key] = m.group(1)
    if not any(ids.values()):
        bm = RE_BRACKET_REQ.search(text)
        if bm:
            tok = bm.group(1)
            if tok.startswith("trace-"):
                ids["trace_id"] = tok
            elif tok.startswith("corr-"):
                ids["correlation_id"] = tok
            else:
                ids["request_id"] = tok
    return ids


def compute_correlation_group(
    trace_id: str | None,
    request_id: str | None,
    correlation_id: str | None,
) -> str:
    """Assign deterministic swimlane key without mixing unrelated requests."""
    if trace_id:
        return f"trace:{trace_id}"
    if request_id:
        return f"req:{request_id}"
    if correlation_id:
        return f"corr:{correlation_id}"
    return "UNCORRELATED"


def _pick_first(obj: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        if k in obj and obj[k] not in (None, ""):
            return obj[k]
    return None


def _parse_otel_or_json_record(
    obj: dict[str, Any],
    source_name: str,
    line_num: int,
    event_counter: int,
) -> LogEvent:
    attrs: dict[str, Any] = {}
    for attr_key in ("attributes", "Attributes", "resource_attributes", "context", "extra", "fields"):
        val = obj.get(attr_key)
        if isinstance(val, dict):
            attrs.update(val)

    # Support OTel resource attributes if present
    res = obj.get("resource")
    if isinstance(res, dict) and isinstance(res.get("attributes"), dict):
        for rk, rv in res["attributes"].items():
            attrs.setdefault(rk, rv)

    is_otel = any(
        k in obj
        for k in (
            "trace_id",
            "TraceId",
            "span_id",
            "SpanId",
            "severity_text",
            "SeverityText",
            "severity_number",
            "SeverityNumber",
            "time_unix_nano",
            "TimeUnixNano",
            "observed_time_unix_nano",
            "body",
            "Body",
        )
    )
    raw_fmt = "otel" if is_otel and any(k in obj for k in ("severity_text", "SeverityText", "severity_number", "SeverityNumber", "body", "Body", "span_id", "SpanId")) else "jsonl"

    ts_raw = _pick_first(
        obj,
        (
            "timestamp",
            "ts",
            "time",
            "@timestamp",
            "datetime",
            "time_unix_nano",
            "TimeUnixNano",
            "observed_time_unix_nano",
            "ObservedTimeUnixNano",
        ),
    )
    ts_str = str(ts_raw) if ts_raw is not None else None

    body_val = _pick_first(obj, ("body", "Body", "message", "msg", "event", "log"))
    if isinstance(body_val, dict):
        message = json.dumps(body_val, ensure_ascii=False)
    elif body_val is not None:
        message = str(body_val)
    else:
        message = json.dumps(obj, ensure_ascii=False)

    inline = _extract_inline_ids(message)
    trace_id = _pick_first(obj, ("trace_id", "traceId", "TraceId")) or _pick_first(attrs, ("trace_id", "traceId")) or inline["trace_id"]
    span_id = _pick_first(obj, ("span_id", "spanId", "SpanId")) or _pick_first(attrs, ("span_id", "spanId")) or inline["span_id"]
    request_id = _pick_first(obj, ("request_id", "requestId", "req_id")) or _pick_first(attrs, ("request_id", "requestId", "http.request_id")) or inline["request_id"]
    correlation_id = _pick_first(obj, ("correlation_id", "correlationId", "corr_id")) or _pick_first(attrs, ("correlation_id", "correlationId")) or inline["correlation_id"]

    service = (
        _pick_first(obj, ("service", "service_name", "logger", "component", "app"))
        or _pick_first(attrs, ("service.name", "service", "component"))
        or Path(source_name).stem
    )

    raw_sev = _pick_first(obj, ("severity_text", "SeverityText", "level", "severity", "lvl", "status_level"))
    sev_num_raw = _pick_first(obj, ("severity_number", "SeverityNumber"))
    severity, severity_num = normalize_severity(raw_sev, sev_num_raw, message)

    # Preserve extra scalar keys in attributes for inspection & redaction
    skip_keys = {
        "timestamp", "ts", "time", "@timestamp", "datetime", "time_unix_nano", "TimeUnixNano",
        "observed_time_unix_nano", "ObservedTimeUnixNano", "body", "Body", "message", "msg",
        "trace_id", "traceId", "TraceId", "span_id", "spanId", "SpanId", "request_id",
        "requestId", "req_id", "correlation_id", "correlationId", "severity_text", "SeverityText",
        "severity_number", "SeverityNumber", "level", "severity", "lvl", "service", "service_name",
        "attributes", "Attributes", "resource",
    }
    for k, v in obj.items():
        if k not in skip_keys and k not in attrs:
            attrs[k] = v

    # Upgrade severity if HTTP >= 500 appears in attributes
    status_code = attrs.get("http.status_code") or attrs.get("status_code") or attrs.get("status")
    if isinstance(status_code, int) and status_code >= 500 and severity_num < 40:
        severity, severity_num = ("ERROR", 40)

    exc_type = _pick_first(obj, ("exception_type", "error.type")) or _pick_first(attrs, ("exception.type", "error.type"))
    exc_msg = _pick_first(obj, ("exception_message", "error.message")) or _pick_first(attrs, ("exception.message", "error.message"))

    return LogEvent(
        event_id=f"ev-{event_counter:04d}",
        source_file=source_name,
        line_number=line_num,
        raw_format=raw_fmt,
        timestamp_raw=ts_str,
        timestamp_utc=None,
        sort_epoch_ns=None,
        tz_status="NO_TIMESTAMP" if not ts_str else "EXPLICIT_TZ",
        severity=severity,
        severity_num=severity_num,
        service=str(service),
        trace_id=str(trace_id) if trace_id is not None else None,
        span_id=str(span_id) if span_id is not None else None,
        request_id=str(request_id) if request_id is not None else None,
        correlation_id=str(correlation_id) if correlation_id is not None else None,
        correlation_group=compute_correlation_group(
            str(trace_id) if trace_id is not None else None,
            str(request_id) if request_id is not None else None,
            str(correlation_id) if correlation_id is not None else None,
        ),
        message=message,
        attributes=attrs,
        exception_type=str(exc_type) if exc_type else None,
        exception_message=str(exc_msg) if exc_msg else None,
    )


def _parse_plain_line(
    line: str,
    source_name: str,
    line_num: int,
    event_counter: int,
) -> LogEvent:
    ts_raw: str | None = None
    raw_fmt = "text"
    service = Path(source_name).stem
    raw_sev: str | None = None
    msg = line.strip()
    attrs: dict[str, Any] = {}

    if m := RE_NGINX_ACCESS.match(msg):
        raw_fmt = "nginx"
        ts_raw = m.group("ts")
        status = int(m.group("status"))
        attrs["client_ip"] = m.group("ip")
        attrs["http.status_code"] = status
        attrs["http.request"] = m.group("req")
        msg = f'{m.group("req")} -> {status} ({m.group("bytes")} bytes){m.group("rest")}'
        service = "nginx"
        raw_sev = "ERROR" if status >= 500 else ("WARNING" if status >= 400 else "INFO")
    elif m := RE_NGINX_ERROR.match(msg):
        raw_fmt = "nginx"
        ts_raw = m.group("ts")
        raw_sev = m.group("lvl")
        service = "nginx"
        msg = m.group("rest")
    elif m := RE_SYSLOG_PREFIX.match(msg):
        raw_fmt = "syslog"
        ts_raw = m.group("ts")
        attrs["host"] = m.group("host")
        service = m.group("proc").strip()
        msg = m.group("rest")
    elif m := RE_PY_LOGGING.match(msg):
        raw_fmt = "uvicorn" if "uvicorn" in (m.group("svc") or "").lower() else "text"
        ts_raw = m.group("ts")
        if m.group("svc"):
            service = m.group("svc").strip()
        raw_sev = m.group("lvl")
        msg = m.group("rest")
    elif m := RE_ISO_PREFIX.match(msg):
        raw_fmt = "text"
        ts_raw = m.group("ts")
        msg = m.group("rest")
    elif m := RE_UVICORN_PLAIN.match(msg):
        raw_fmt = "uvicorn"
        raw_sev = m.group("lvl")
        service = "uvicorn"
        msg = m.group("rest")

    # Also detect HTTP 5xx in plain-text lines
    if hm := RE_HTTP_STATUS.search(msg):
        code_str = hm.group(1) or hm.group(2) or hm.group(3)
        if code_str:
            code = int(code_str)
            attrs.setdefault("http.status_code", code)
            if code >= 500 and not raw_sev:
                raw_sev = "ERROR"

    inline = _extract_inline_ids(line)
    # Strip trailing service tag like `[worker]` if present before message
    svc_match = re.match(r"^\[(?!(?:req|trace|corr)-)([A-Za-z0-9_.-]+)\]\s+(.*)$", msg)
    if svc_match:
        service = svc_match.group(1)
        msg = svc_match.group(2)

    severity, severity_num = normalize_severity(raw_sev, None, msg)

    return LogEvent(
        event_id=f"ev-{event_counter:04d}",
        source_file=source_name,
        line_number=line_num,
        raw_format=raw_fmt,
        timestamp_raw=ts_raw,
        timestamp_utc=None,
        sort_epoch_ns=None,
        tz_status="NO_TIMESTAMP" if not ts_raw else "EXPLICIT_TZ",
        severity=severity,
        severity_num=severity_num,
        service=service,
        trace_id=inline["trace_id"],
        span_id=inline["span_id"],
        request_id=inline["request_id"],
        correlation_id=inline["correlation_id"],
        correlation_group=compute_correlation_group(
            inline["trace_id"], inline["request_id"], inline["correlation_id"]
        ),
        message=msg,
        attributes=attrs,
    )


def ingest_logs(
    inputs: Iterable[str | Path],
    *,
    max_lines: int | None = None,
) -> tuple[list[LogEvent], list[str], int, bool]:
    """Stream log files without mutating originals, respecting bounded `max_lines`.

    Returns:
        (events, source_paths, total_lines_read, truncated_by_max_lines)
    """
    paths = resolve_log_paths(inputs)
    events: list[LogEvent] = []
    total_lines_read = 0
    truncated = False
    event_counter = 1

    for path in paths:
        source_label = str(path)
        pending_tb: dict[str, Any] | None = None

        def flush_tb() -> None:
            nonlocal pending_tb, event_counter
            if not pending_tb:
                return
            ev: LogEvent = pending_tb["event"]
            ev.traceback_frames = pending_tb["frames"]
            ev.exception_type = pending_tb["exc_type"]
            ev.exception_message = pending_tb["exc_msg"]
            if ev.exception_type:
                ev.message = f"{ev.exception_type}: {ev.exception_message or ''}".strip(": ")
            ev.severity = "ERROR" if ev.severity_num < 40 else ev.severity
            ev.severity_num = max(ev.severity_num, 40)
            events.append(ev)
            pending_tb = None

        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line_num, raw_line in enumerate(fh, start=1):
                if max_lines is not None and total_lines_read >= max_lines:
                    truncated = True
                    break
                total_lines_read += 1
                stripped = raw_line.rstrip("\r\n")
                if not stripped.strip():
                    if pending_tb and pending_tb["exc_type"]:
                        flush_tb()
                    continue

                # Continue accumulating active multi-line Python traceback
                if pending_tb is not None:
                    if fm := RE_FRAME.match(stripped):
                        pending_tb["frames"].append(
                            TracebackFrame(
                                file_path=fm.group("file"),
                                line_number=int(fm.group("line")),
                                function_name=fm.group("func").strip(),
                            )
                        )
                        continue
                    if stripped.startswith(("    ", "\t")) and pending_tb["frames"]:
                        last_frame: TracebackFrame = pending_tb["frames"][-1]
                        if not last_frame.code_line and not stripped.strip().startswith("^"):
                            last_frame.code_line = stripped.strip()
                        continue
                    if stripped.startswith(("During handling of", "The above exception was the direct cause")):
                        continue
                    if em := RE_EXCEPTION_LINE.match(stripped.strip()):
                        pending_tb["exc_type"] = em.group("exc")
                        pending_tb["exc_msg"] = (em.group("msg") or "").strip()
                        flush_tb()
                        continue
                    # Unexpected non-traceback line ends the traceback block
                    flush_tb()

                # Check if line begins a Python traceback
                if RE_TRACEBACK_START.search(stripped):
                    base_ev = _parse_plain_line(stripped, source_label, line_num, event_counter)
                    # Inherit metadata from immediately preceding event in the same file if missing
                    if events and events[-1].source_file == source_label:
                        prev = events[-1]
                        if not base_ev.timestamp_raw:
                            base_ev.timestamp_raw = prev.timestamp_raw
                        if base_ev.correlation_group == "UNCORRELATED" and prev.correlation_group != "UNCORRELATED":
                            base_ev.trace_id = prev.trace_id
                            base_ev.span_id = prev.span_id
                            base_ev.request_id = prev.request_id
                            base_ev.correlation_id = prev.correlation_id
                            base_ev.correlation_group = prev.correlation_group
                        if base_ev.service == Path(source_label).stem:
                            base_ev.service = prev.service
                    base_ev.raw_format = "traceback"
                    base_ev.severity = "ERROR"
                    base_ev.severity_num = 40
                    pending_tb = {
                        "event": base_ev,
                        "frames": [],
                        "exc_type": None,
                        "exc_msg": "",
                    }
                    event_counter += 1
                    continue

                # Try JSON / OTel JSONL
                s_lstrip = stripped.lstrip()
                if s_lstrip.startswith("{"):
                    try:
                        parsed = json.loads(s_lstrip)
                    except json.JSONDecodeError:
                        parsed = None
                    if isinstance(parsed, dict):
                        # Handle OTel export envelope {"resourceLogs": [...]}
                        if "resourceLogs" in parsed and isinstance(parsed["resourceLogs"], list):
                            for rl in parsed["resourceLogs"]:
                                res_attrs = rl.get("resource", {}) if isinstance(rl, dict) else {}
                                for sl in rl.get("scopeLogs", []) if isinstance(rl, dict) else []:
                                    for lr in sl.get("logRecords", []) if isinstance(sl, dict) else []:
                                        if isinstance(lr, dict):
                                            lr_copy = dict(lr)
                                            lr_copy.setdefault("resource", res_attrs)
                                            events.append(
                                                _parse_otel_or_json_record(lr_copy, source_label, line_num, event_counter)
                                            )
                                            event_counter += 1
                        else:
                            events.append(
                                _parse_otel_or_json_record(parsed, source_label, line_num, event_counter)
                            )
                            event_counter += 1
                        continue

                events.append(_parse_plain_line(stripped, source_label, line_num, event_counter))
                event_counter += 1

        flush_tb()
        if truncated:
            break

    return events, [str(p) for p in paths], total_lines_read, truncated
