---
name: logcase
description: "Correlate interleaved JSONL, OpenTelemetry, syslog/uvicorn/nginx logs, and multi-line Python tracebacks without mixing unrelated requests; flag MISSING_TZ and CLOCK_SKEW_SUSPECTED explicitly; scrub secrets and PII locally; and rank earliest upstream root triggers ahead of downstream 502/retry cascades. Use when debugging crashes, auditing logs, inspecting STDERR tracebacks, or running /logcase."
---

# Log and Disorder (`/logcase`)

*Every crash has a story. Read the receipts.*

Log and Disorder (`logcase`) acts like a deadpan homicide detective walking an `STDERR` crime scene. It streams multi-service logs read-only with bounded `--max-lines`, refuses to guess missing timezones, keeps interleaved requests separated by `trace_id` / `request_id` / `correlation_id`, scrubs secrets locally before reporting, and ranks the earliest upstream trigger ahead of loud downstream 502 and retry cascades.

## Short Command and Host Syntax

- **Terminal CLI**: `logcase --help` (or `python <skill-dir>/scripts/logcase.py --help`)
- **Antigravity**: `/logcase`
- **Claude**: `/log-and-disorder:logcase`
- **ChatGPT / Codex**: Mention `Log and Disorder` or `$logcase` with the target log path or command

## Four-Stage Forensic Workflow

### 1. Bounded Read-Only Ingestion (`ingest`, `timeline`)
Stream JSONL, OpenTelemetry `LogRecord` entries, syslog/uvicorn/nginx lines, and multi-line Python tracebacks with exact `source_file:line_number` receipts:

```shell
python <skill-dir>/scripts/logcase.py timeline \
  --logs examples/midnight-cascade/gateway.jsonl examples/midnight-cascade/worker.log \
  --max-lines 500
```

Original log files are opened read-only and never modified. Naive timestamps without an explicit UTC offset receive `MISSING_TZ`, and backward or causally inverted host clocks receive `CLOCK_SKEW_SUSPECTED`.

### 2. Strict Request & Trace Isolation (`trace`, `redact`)
Filter a single `trace_id`, `request_id`, or `correlation_id` without mixing unrelated traffic (`UNCORRELATED` events stay separate), and scrub credentials locally:

```shell
python <skill-dir>/scripts/logcase.py trace req-404 --logs examples/midnight-cascade/ --redact --redact-ips
```

Built-in rules scrub `Authorization` / `Bearer` tokens, `sk-...`, `ghp_...`, AWS `AKIA...`, JWTs, DB connection string passwords (`postgres://user:pass@`), and emails, plus custom `--redact-patterns`. Every preview lists explicit regex coverage limitations (`references/otel-and-redaction-spec.md`).

### 3. Root Cause vs. Cascade Ranking & Repro (`suspects`, `repro`, `report`)
Separate earliest upstream triggers (`ROOT_CAUSE_CANDIDATE`: pool exhaustion, timeouts, unhandled `KeyError`/`ValueError`, OOM/disk full) from downstream `502`/`503`/retry noise (`DOWNSTREAM_CASCADE`), map Python traceback frames to `--repo`, and render an offline dark-mode HTML **Incident Caseboard**:

```shell
python <skill-dir>/scripts/logcase.py report \
  --logs examples/midnight-cascade/gateway.jsonl examples/midnight-cascade/worker.log examples/midnight-cascade/billing_otel.jsonl \
  --repo examples/midnight-cascade \
  --format html \
  --output incident-caseboard.html
```

Generate a sanitized, zero-network local reproduction harness without touching disk via `--dry-run`:

```shell
python <skill-dir>/scripts/logcase.py repro --logs examples/midnight-cascade/ --repo examples/midnight-cascade --dry-run
```

### 4. Offline Demo and Diagnostics (`demo`, `doctor`)
Verify zero-dependency Python readiness and run the bundled `midnight-cascade` crime scene:

```shell
python <skill-dir>/scripts/logcase.py doctor
python <skill-dir>/scripts/logcase.py demo --verbose
```

Consult `references/worked-example.md` for worked inputs and outputs, and `assets/logcase.config.example.json` for reusable CLI defaults.
