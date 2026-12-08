"""Local-first fail-safe secret and PII scrubber with explicit coverage limitations."""

from __future__ import annotations

import copy
import re
from typing import Any, Iterable

from .models import LogEvent, RedactionSummary

RE_AUTH_BEARER = re.compile(
    r"(?i)(\bAuthorization\b\s*[:=]\s*Bearer\s+)[A-Za-z0-9._~+/=-]{6,}|\b(Bearer\s+)[A-Za-z0-9._~+/=-]{10,}"
)
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")
RE_SK_KEY = re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{10,}\b")
RE_GH_TOKEN = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b|\bgithub_pat_[A-Za-z0-9_]{16,}\b")
RE_AWS_AKIA = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
RE_DB_URL_PASS = re.compile(
    r"((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/@\"']+:)"
    r"([^@\s/\"']+)"
    r"(@)"
)
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_KV_SECRET = re.compile(
    r"(?i)(\b(?:password|passwd|secret|api_key|apikey|x-api-key|access_token|refresh_token|client_secret)\b\s*[:=]\s*[\"']?)([^\"'\s,;}\]]{4,})"
)
RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

SENSITIVE_ATTR_KEYS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "token",
    "cookie",
    "set-cookie",
}


def build_coverage_limitations(*, redact_ips: bool, custom_count: int) -> list[str]:
    """Return explicit honest caveats about what regex redaction cannot guarantee."""
    limits = [
        "Regex scrubbing cannot detect arbitrary high-entropy secrets lacking known prefixes (sk-, ghp_, AKIA, eyJ) or key labels.",
        "Base64-encoded, compressed, URL-escaped, or multi-line split credentials may evade pattern matching.",
        "Unstructured personal names, phone numbers, and free-text PII without email syntax are not automatically scrubbed.",
    ]
    if not redact_ips:
        limits.append("IPv4 addresses are preserved for host correlation unless --redact-ips is enabled.")
    if custom_count == 0:
        limits.append("No custom --redact-patterns supplied; organization-specific token prefixes require explicit patterns.")
    return limits


def _mask_preview(raw: str) -> str:
    if len(raw) <= 8:
        return "***"
    return f"{raw[:4]}...{raw[-2:]}"


def scrub_text(
    text: str,
    *,
    redact_ips: bool = False,
    custom_regexes: list[re.Pattern[str]] | None = None,
    provenance: str = "",
    findings: list[dict[str, Any]] | None = None,
    counts: dict[str, int] | None = None,
) -> tuple[str, int]:
    """Scrub secrets and PII from a string and record per-category counts."""
    if not text:
        return text, 0
    total = 0

    def record(cat: str, matched: str) -> str:
        nonlocal total
        total += 1
        if counts is not None:
            counts[cat] = counts.get(cat, 0) + 1
        if findings is not None and len(findings) < 200:
            findings.append(
                {
                    "category": cat,
                    "provenance": provenance,
                    "preview_masked": _mask_preview(matched),
                }
            )
        return f"[REDACTED:{cat}]"

    out = text

    def _sub_bearer(m: re.Match[str]) -> str:
        prefix = m.group(1) or m.group(2) or "Bearer "
        return prefix + record("BEARER_TOKEN", m.group(0))

    out = RE_AUTH_BEARER.sub(_sub_bearer, out)
    out = RE_JWT.sub(lambda m: record("JWT", m.group(0)), out)
    out = RE_SK_KEY.sub(lambda m: record("API_KEY_SK", m.group(0)), out)
    out = RE_GH_TOKEN.sub(lambda m: record("GITHUB_TOKEN", m.group(0)), out)
    out = RE_AWS_AKIA.sub(lambda m: record("AWS_ACCESS_KEY", m.group(0)), out)
    out = RE_DB_URL_PASS.sub(
        lambda m: f"{m.group(1)}{record('DB_PASSWORD', m.group(2))}{m.group(3)}",
        out,
    )
    out = RE_KV_SECRET.sub(
        lambda m: f"{m.group(1)}{record('SECRET_KV', m.group(2))}",
        out,
    )
    out = RE_EMAIL.sub(lambda m: record("EMAIL", m.group(0)), out)

    if redact_ips:
        out = RE_IPV4.sub(lambda m: record("IP_ADDRESS", m.group(0)), out)

    if custom_regexes:
        for idx, pat in enumerate(custom_regexes, start=1):
            out = pat.sub(lambda m, i=idx: record(f"CUSTOM_{i}", m.group(0)), out)

    return out, total


def _scrub_obj(
    obj: Any,
    *,
    key_name: str = "",
    redact_ips: bool = False,
    custom_regexes: list[re.Pattern[str]] | None = None,
    provenance: str = "",
    findings: list[dict[str, Any]] | None = None,
    counts: dict[str, int] | None = None,
) -> tuple[Any, int]:
    if isinstance(obj, dict):
        total = 0
        res: dict[str, Any] = {}
        for k, v in obj.items():
            cleaned, c = _scrub_obj(
                v,
                key_name=str(k),
                redact_ips=redact_ips,
                custom_regexes=custom_regexes,
                provenance=provenance,
                findings=findings,
                counts=counts,
            )
            res[k] = cleaned
            total += c
        return res, total
    if isinstance(obj, list):
        total = 0
        res_list: list[Any] = []
        for item in obj:
            cleaned, c = _scrub_obj(
                item,
                key_name=key_name,
                redact_ips=redact_ips,
                custom_regexes=custom_regexes,
                provenance=provenance,
                findings=findings,
                counts=counts,
            )
            res_list.append(cleaned)
            total += c
        return res_list, total
    if isinstance(obj, str):
        if key_name.lower() in SENSITIVE_ATTR_KEYS and not obj.startswith("[REDACTED:"):
            # Run scrub_text first so specific categories like BEARER_TOKEN or JWT win when matched
            cleaned, c = scrub_text(
                obj,
                redact_ips=redact_ips,
                custom_regexes=custom_regexes,
                provenance=provenance,
                findings=findings,
                counts=counts,
            )
            if c > 0:
                return cleaned, c
            if counts is not None:
                counts["SENSITIVE_FIELD"] = counts.get("SENSITIVE_FIELD", 0) + 1
            if findings is not None and len(findings) < 200:
                findings.append(
                    {
                        "category": "SENSITIVE_FIELD",
                        "provenance": provenance,
                        "preview_masked": _mask_preview(obj),
                    }
                )
            return "[REDACTED:SENSITIVE_FIELD]", 1
        return scrub_text(
            obj,
            redact_ips=redact_ips,
            custom_regexes=custom_regexes,
            provenance=provenance,
            findings=findings,
            counts=counts,
        )
    return obj, 0


def redact_events(
    events: Iterable[LogEvent],
    *,
    redact_ips: bool = False,
    redact_patterns: Iterable[str] = (),
) -> tuple[list[LogEvent], RedactionSummary]:
    """Scrub secrets & PII in-memory across all events without modifying original log files."""
    compiled: list[re.Pattern[str]] = []
    for raw_pat in redact_patterns:
        if raw_pat:
            try:
                compiled.append(re.compile(raw_pat))
            except re.error as exc:
                raise ValueError(f"Invalid --redact-patterns regex '{raw_pat}': {exc}") from exc

    counts: dict[str, int] = {}
    findings: list[dict[str, Any]] = []
    redacted_events: list[LogEvent] = []
    total_redactions = 0

    for ev in events:
        ev_copy = copy.deepcopy(ev)
        prov = ev_copy.provenance

        clean_msg, c_msg = scrub_text(
            ev_copy.message,
            redact_ips=redact_ips,
            custom_regexes=compiled,
            provenance=prov,
            findings=findings,
            counts=counts,
        )
        ev_copy.redacted_message = clean_msg
        ev_copy.message = clean_msg
        total_redactions += c_msg

        if ev_copy.exception_message:
            clean_exc, c_exc = scrub_text(
                ev_copy.exception_message,
                redact_ips=redact_ips,
                custom_regexes=compiled,
                provenance=prov,
                findings=findings,
                counts=counts,
            )
            ev_copy.exception_message = clean_exc
            total_redactions += c_exc

        clean_attrs, c_attrs = _scrub_obj(
            ev_copy.attributes,
            redact_ips=redact_ips,
            custom_regexes=compiled,
            provenance=prov,
            findings=findings,
            counts=counts,
        )
        ev_copy.attributes = clean_attrs
        total_redactions += c_attrs

        for frame in ev_copy.traceback_frames:
            if frame.code_line:
                clean_code, c_code = scrub_text(
                    frame.code_line,
                    redact_ips=redact_ips,
                    custom_regexes=compiled,
                    provenance=prov,
                    findings=findings,
                    counts=counts,
                )
                frame.code_line = clean_code
                total_redactions += c_code

        redacted_events.append(ev_copy)

    summary = RedactionSummary(
        total_redactions=total_redactions,
        counts_by_category=counts,
        findings=findings,
        ips_redacted=redact_ips,
        custom_patterns_count=len(compiled),
        coverage_limitations=build_coverage_limitations(
            redact_ips=redact_ips,
            custom_count=len(compiled),
        ),
    )
    return redacted_events, summary
