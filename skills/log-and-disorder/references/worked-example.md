# Worked Example: Midnight Cascade Crime Scene

This walkthrough uses the bundled fixture under `examples/midnight-cascade/`:

- `gateway.jsonl`: interleaved `req-200` (healthy) and `req-404` (failing), naive timestamp on line 2 (`MISSING_TZ`), leaked `Bearer sk-live-demo9876543210` and `alice.ops@example.com`, plus downstream `502 Bad Gateway` retries.
- `worker.log`: DB URL with embedded password `postgres://billing:SuperSecretDb99@db.internal:5432/prod` and a multi-line Python traceback pointing to `/srv/app/service_handler.py` (`KeyError: 'settlement_currency'`).
- `billing_otel.jsonl`: OpenTelemetry `LogRecord` entries showing `DB pool exhausted (max_connections=20)` at `00:01:03.050Z` (`trace-404-midnight`) and `ghp_...` token inside `attributes`.
- `healthy_run.jsonl`: clean control log (`PASS`).

## Command

```shell
logcase report \
  --logs examples/midnight-cascade/gateway.jsonl examples/midnight-cascade/worker.log examples/midnight-cascade/billing_otel.jsonl \
  --repo examples/midnight-cascade \
  --trace-id req-404 \
  --redact \
  --verbose
```

## Expected Findings

1. **Strict Trace Separation**: Events for `req-200` (`trace-200-healthy`) are excluded completely when `--trace-id req-404` is active.
2. **Clock Uncertainty Flagged**: `gateway.jsonl:2` carries `MISSING_TZ` because `2026-12-08 00:01:02.950` lacks a timezone offset.
3. **Secrets Scrubbed Locally**: Bearer `sk-live-...`, `alice.ops@example.com`, `SuperSecretDb99` in the PostgreSQL URL, and `ghp_...` are replaced with `[REDACTED:...]` tags without altering any file in `examples/midnight-cascade/`.
4. **Root Cause Ahead of Cascade**:
   - `#1 [ROOT_CAUSE_CANDIDATE]` `Connection pool exhaustion` (`billing_otel.jsonl:1`, `00:01:03.050Z`)
   - `#2 [ROOT_CAUSE_CANDIDATE]` `Unhandled Python exception: KeyError: 'settlement_currency'` (`worker.log:3`, mapped to `service_handler.py`)
   - `#3 [DOWNSTREAM_CASCADE]` `Downstream 5xx/retry cascade (3x): retrying upstream billing worker...` (`gateway.jsonl:4`, `gateway.jsonl:5`, `billing_otel.jsonl:3`)
