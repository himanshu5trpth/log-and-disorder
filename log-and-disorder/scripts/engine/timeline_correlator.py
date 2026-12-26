"""Timestamp normalization with explicit clock-uncertainty flags and strict trace swimlane grouping."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Iterable

from .models import LogEvent

RE_NGINX_ACCESS_TS = re.compile(r"^(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4})$")
RE_NGINX_ERROR_TS = re.compile(r"^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})$")
RE_SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})$")
RE_ISO_OFFSET = re.compile(r"(Z|[+-]\d{2}:?\d{2})$")


def parse_timestamp_utc(raw: str | None, *, default_year: int = 2026) -> tuple[str | None, int | None, str]:
    """Parse ISO-8601, epoch (s/ms/us/ns), nginx, or syslog timestamp into UTC + tz_status.

    Never silently treats naive timestamps as authoritative UTC; always marks `MISSING_TZ`.
    """
    if raw is None:
        return None, None, "NO_TIMESTAMP"
    text = str(raw).strip()
    if not text:
        return None, None, "NO_TIMESTAMP"

    # 1. Numeric epoch (seconds, ms, us, ns)
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        try:
            if "." in text:
                val = float(text)
                ns = int(val * 1_000_000_000)
                dt = datetime.fromtimestamp(val, tz=timezone.utc)
            else:
                ival = int(text)
                if ival >= 10**17:  # nanoseconds
                    ns = ival
                    dt = datetime.fromtimestamp(ival / 1_000_000_000, tz=timezone.utc)
                elif ival >= 10**14:  # microseconds
                    ns = ival * 1_000
                    dt = datetime.fromtimestamp(ival / 1_000_000, tz=timezone.utc)
                elif ival >= 10**11:  # milliseconds
                    ns = ival * 1_000_000
                    dt = datetime.fromtimestamp(ival / 1_000, tz=timezone.utc)
                else:  # seconds
                    ns = ival * 1_000_000_000
                    dt = datetime.fromtimestamp(ival, tz=timezone.utc)
            return dt.isoformat().replace("+00:00", "Z"), ns, "EXPLICIT_TZ"
        except (OSError, OverflowError, ValueError):
            return None, None, "NO_TIMESTAMP"

    # 2. Nginx access log format: 08/Dec/2026:00:01:05 +0000
    if RE_NGINX_ACCESS_TS.match(text):
        try:
            dt = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
            ns = int(dt.timestamp() * 1_000_000_000)
            return dt.isoformat().replace("+00:00", "Z"), ns, "EXPLICIT_TZ"
        except ValueError:
            pass

    # 3. Nginx error log format (naive): 2026/12/08 00:01:05
    if RE_NGINX_ERROR_TS.match(text):
        try:
            dt = datetime.strptime(text, "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
            ns = int(dt.timestamp() * 1_000_000_000)
            return dt.isoformat().replace("+00:00", "Z") + " (naive-assumed-UTC)", ns, "MISSING_TZ"
        except ValueError:
            pass

    # 4. Syslog RFC3164 (missing year and timezone): Dec  8 00:01:03
    if RE_SYSLOG_TS.match(text):
        try:
            collapsed = re.sub(r"\s+", " ", text)
            dt = datetime.strptime(f"{default_year} {collapsed}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            ns = int(dt.timestamp() * 1_000_000_000)
            return dt.isoformat().replace("+00:00", "Z") + " (naive-assumed-UTC)", ns, "MISSING_TZ"
        except ValueError:
            pass

    # 5. ISO-8601 (with or without explicit offset, comma or dot fractional seconds)
    iso_cand = text.replace(",", ".")
    has_tz = bool(RE_ISO_OFFSET.search(iso_cand))
    if iso_cand.endswith("Z"):
        iso_cand = iso_cand[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", iso_cand):
        iso_cand = iso_cand[:-2] + ":" + iso_cand[-2:]

    try:
        dt = datetime.fromisoformat(iso_cand)
        if dt.tzinfo is None or not has_tz:
            dt_utc = dt.replace(tzinfo=timezone.utc)
            ns = int(dt_utc.timestamp() * 1_000_000_000)
            return dt_utc.isoformat().replace("+00:00", "Z") + " (naive-assumed-UTC)", ns, "MISSING_TZ"
        dt_utc = dt.astimezone(timezone.utc)
        ns = int(dt_utc.timestamp() * 1_000_000_000)
        return dt_utc.isoformat().replace("+00:00", "Z"), ns, "EXPLICIT_TZ"
    except ValueError:
        return None, None, "NO_TIMESTAMP"


def _is_cascade_symptom(ev: LogEvent) -> bool:
    msg = ev.message.lower()
    code = ev.attributes.get("http.status_code") or ev.attributes.get("status")
    if isinstance(code, int) and code in (502, 503, 504):
        return True
    return any(tok in msg for tok in ("502", "bad gateway", "retrying", "retry attempt", "downstream"))


def _is_upstream_trigger(ev: LogEvent) -> bool:
    if ev.traceback_frames or ev.exception_type:
        return True
    msg = ev.message.lower()
    return any(
        tok in msg
        for tok in (
            "pool exhausted",
            "connection refused",
            "timed out",
            "timeout",
            "keyerror",
            "valueerror",
            "out of memory",
            "disk full",
        )
    )


def detect_clock_anomalies(events: list[LogEvent]) -> None:
    """Populate `clock_flags` (`MISSING_TZ`, `CLOCK_SKEW_SUSPECTED`) in place."""
    # 1. Flag missing timezone on every naive event
    for ev in events:
        ev.clock_flags = []
        if ev.tz_status == "MISSING_TZ":
            ev.clock_flags.append("MISSING_TZ")
        elif ev.tz_status == "NO_TIMESTAMP":
            ev.clock_flags.append("NO_TIMESTAMP")

    # 2. Check within-file monotonic regression (> 1s backward jump in the same log file)
    last_ns_by_file: dict[str, int] = {}
    for ev in events:
        if ev.sort_epoch_ns is None:
            continue
        prev_ns = last_ns_by_file.get(ev.source_file)
        if prev_ns is not None and (prev_ns - ev.sort_epoch_ns) > 1_000_000_000:
            if "CLOCK_SKEW_SUSPECTED" not in ev.clock_flags:
                ev.clock_flags.append("CLOCK_SKEW_SUSPECTED")
            if ev.tz_status == "EXPLICIT_TZ":
                ev.tz_status = "CLOCK_SKEW_SUSPECTED"
        last_ns_by_file[ev.source_file] = max(prev_ns or 0, ev.sort_epoch_ns)

    # 3. Check within-trace huge skew (> 300s across same request) or causal inversion
    by_group: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        if ev.correlation_group != "UNCORRELATED":
            by_group[ev.correlation_group].append(ev)

    for group_events in by_group.values():
        timed = [e for e in group_events if e.sort_epoch_ns is not None]
        if len(timed) < 2:
            continue
        min_ns = min(e.sort_epoch_ns for e in timed if e.sort_epoch_ns is not None)
        max_ns = max(e.sort_epoch_ns for e in timed if e.sort_epoch_ns is not None)
        if (max_ns - min_ns) > 300_000_000_000:
            # One host clock or naive timezone offset is likely skewed across the same request
            for e in timed:
                if e.tz_status == "MISSING_TZ" or e.sort_epoch_ns == max_ns or e.sort_epoch_ns == min_ns:
                    if "CLOCK_SKEW_SUSPECTED" not in e.clock_flags:
                        e.clock_flags.append("CLOCK_SKEW_SUSPECTED")

        # Causal inversion: downstream 502/retry recorded earlier than upstream trigger
        upstream_ns = [
            e.sort_epoch_ns for e in timed if _is_upstream_trigger(e) and e.sort_epoch_ns is not None
        ]
        if upstream_ns:
            earliest_trigger = min(upstream_ns)
            for e in timed:
                if _is_cascade_symptom(e) and e.sort_epoch_ns is not None and (earliest_trigger - e.sort_epoch_ns) > 50_000_000:
                    if "CLOCK_SKEW_SUSPECTED" not in e.clock_flags:
                        e.clock_flags.append("CLOCK_SKEW_SUSPECTED")


def correlate_timeline(
    events: Iterable[LogEvent],
    *,
    since_ns: int | None = None,
    until_ns: int | None = None,
) -> tuple[list[LogEvent], dict[str, list[str]], str, str]:
    """Normalize timestamps, flag uncertainty, sort chronologically, and build trace swimlanes.

    Returns:
        (sorted_events, swimlanes, timestamps_status, correlation_status)
    """
    ev_list = []
    for ev in events:
        ts_utc, sort_ns, tz_status = parse_timestamp_utc(ev.timestamp_raw)
        ev.timestamp_utc = ts_utc
        ev.sort_epoch_ns = sort_ns
        ev.tz_status = tz_status
        if tz_status == "EXPLICIT_TZ" and sort_ns is not None:
            if (since_ns is not None and sort_ns < since_ns) or (until_ns is not None and sort_ns > until_ns):
                continue
        ev_list.append(ev)

    detect_clock_anomalies(ev_list)

    sorted_events = sorted(
        ev_list,
        key=lambda e: (
            0 if e.sort_epoch_ns is not None else 1,
            e.sort_epoch_ns if e.sort_epoch_ns is not None else 0,
            e.source_file,
            e.line_number,
        ),
    )

    swimlanes: dict[str, list[str]] = defaultdict(list)
    for ev in sorted_events:
        swimlanes[ev.correlation_group].append(ev.event_id)

    has_missing_tz = any("MISSING_TZ" in e.clock_flags for e in sorted_events)
    has_skew = any("CLOCK_SKEW_SUSPECTED" in e.clock_flags for e in sorted_events)
    has_any_ts = any(e.sort_epoch_ns is not None for e in sorted_events)

    if not sorted_events or not has_any_ts:
        timestamps_status = "UNKNOWN"
    elif has_missing_tz or has_skew:
        timestamps_status = "WARNING"
    else:
        timestamps_status = "PASS"

    correlated_groups = [k for k in swimlanes if k != "UNCORRELATED"]
    if not sorted_events:
        correlation_status = "UNKNOWN"
    elif correlated_groups:
        correlation_status = "PASS"
    else:
        correlation_status = "WARNING"

    return sorted_events, dict(swimlanes), timestamps_status, correlation_status


def filter_events_by_trace(events: Iterable[LogEvent], trace_query: str) -> list[LogEvent]:
    """Return only events matching `trace_query` across trace_id, request_id, correlation_id, or swimlane key."""
    q = trace_query.strip()
    matched: list[LogEvent] = []
    for ev in events:
        if q in (ev.trace_id, ev.request_id, ev.correlation_id, ev.correlation_group):
            matched.append(ev)
        elif ev.correlation_group.endswith(f":{q}"):
            matched.append(ev)
    return matched
