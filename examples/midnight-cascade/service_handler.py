"""Bundled sample handler referenced by `worker.log` traceback for --repo mapping."""

from __future__ import annotations

from typing import Any


def normalize_currency(payload: dict[str, Any]) -> str:
    """Extract settlement currency without defensive fallback (triggers KeyError in demo)."""
    return str(payload["settlement_currency"]).upper()


def process_settlement(payload: dict[str, Any]) -> dict[str, Any]:
    """Process a billing settlement payload from the midnight-cascade fixture."""
    trace_lane = payload.get("trace_lane", "unknown")
    currency = normalize_currency(payload)
    return {"status": "settled", "trace_lane": trace_lane, "currency": currency}
