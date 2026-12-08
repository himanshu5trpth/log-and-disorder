# OpenTelemetry Correlation, Clock Discipline, and Redaction Spec

## 1. Five-State Forensic Taxonomy

| Status | Meaning |
| --- | --- |
| `PASS` | Logs ingested cleanly, explicit UTC offsets present, correlation lanes formed, and zero error suspects found |
| `FAIL` | Error/critical events or `ROOT_CAUSE_CANDIDATE` suspects detected |
| `WARNING` | Truncated by `--max-lines`, `MISSING_TZ`, `CLOCK_SKEW_SUSPECTED`, unmapped `--repo` frames, or non-root errors |
| `NOT_RUN` | Optional check (such as `repo_mapping` without `--repo`) was not requested |
| `UNKNOWN` | No readable events parsed or input directory/repo missing |

## 2. OpenTelemetry LogRecord Mapping

`log_ingestor.py` parses both flat OTel JSONL records and nested `resourceLogs -> scopeLogs -> logRecords` envelopes:

- **Timestamps**: `time_unix_nano` / `TimeUnixNano` / `observed_time_unix_nano` / `timestamp` (ISO-8601, epoch s/ms/us/ns).
- **Trace Context**: `trace_id` / `TraceId`, `span_id` / `SpanId`, plus `request_id` and `correlation_id` in top-level fields or `attributes`.
- **Severity**: `severity_text` / `SeverityText` and numeric `severity_number` / `SeverityNumber` (`1-8` DEBUG, `9-12` INFO, `13-16` WARNING, `17-20` ERROR, `21-24` CRITICAL).
- **Service**: `service.name` inside `resource.attributes` or `attributes`, falling back to `service` or filename stem.

## 3. Clock Uncertainty Discipline

1. **`EXPLICIT_TZ`**: ISO-8601 with `Z` or numeric offset (`+HH:MM`), RFC2822/nginx access offset, or Unix epoch.
2. **`MISSING_TZ`**: Naive timestamps (e.g. `2026-12-08 00:01:02.950`, syslog `Dec  8 00:01:03`, nginx error `2026/12/08 00:01:05`). Displayed with `(naive-assumed-UTC)` and flagged explicitly.
3. **`CLOCK_SKEW_SUSPECTED`**: Triggered when sequential lines in a single file jump backward by more than 1 second, when events in the same trace span more than 300 seconds, or when a downstream 502/retry symptom in a trace carries an earlier timestamp than its upstream trigger.

## 4. Local Redaction Patterns and Honest Coverage Limits

Built-in patterns scrub in-memory before rendering or writing reports:

- `Authorization` / `Bearer` tokens (`[REDACTED:BEARER_TOKEN]`)
- `sk-...` API keys (`[REDACTED:API_KEY_SK]`)
- `ghp_...` / `github_pat_...` tokens (`[REDACTED:GITHUB_TOKEN]`)
- AWS `AKIA...` access key IDs (`[REDACTED:AWS_ACCESS_KEY]`)
- JWTs `eyJ...` (`[REDACTED:JWT]`)
- DB connection URL passwords `postgres://user:PASS@host` (`[REDACTED:DB_PASSWORD]`)
- Emails (`[REDACTED:EMAIL]`)
- Generic sensitive keys (`password`, `secret`, `api_key`, `token`, `cookie`)
- IPv4 addresses (`[REDACTED:IP_ADDRESS]`) when `--redact-ips` is set
- User-supplied `--redact-patterns` regexes (`[REDACTED:CUSTOM_N]`)

### Explicit Coverage Limitations

- Arbitrary high-entropy secrets lacking known prefixes or key labels will not match built-in regexes.
- Base64-encoded, compressed, URL-encoded, or multi-line split secrets can bypass pattern scanning.
- Unstructured PII (names, phone numbers, street addresses) is not automatically scrubbed.
- IPv4 addresses remain visible unless `--redact-ips` is enabled.
