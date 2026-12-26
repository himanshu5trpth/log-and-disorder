<p align="center"><img src="assets/logo.png" width="220" alt="Log and Disorder logo"></p>

<h1 align="center">Log and Disorder</h1>

<p align="center"><i>Every crash has a story. Read the receipts.</i></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-287c65" alt="MIT License"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/version-0.1.0-4268b2" alt="Version 0.1.0"></a>
  <a href="#install"><img src="https://img.shields.io/badge/platforms-Claude%20%7C%20Antigravity%20%7C%20ChatGPT%20%2F%20Codex-0ea5a4" alt="Supported Platforms"></a>
  <a href="https://github.com/himanshu5trpth/log-and-disorder/actions/workflows/ci.yml"><img src="https://github.com/himanshu5trpth/log-and-disorder/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
</p>

Log and Disorder (`/logcase`) investigates multi-service crashes from raw logs without modifying source files or guessing missing timezones. It streams JSONL, OpenTelemetry `LogRecord` entries, syslog/uvicorn/nginx lines, and multi-line Python tracebacks, keeps concurrent requests in separate trace swimlanes, scrubs secrets locally, and ranks the earliest upstream trigger ahead of downstream `502` and retry noise.

## Why it matters and who benefits

Production incidents scatter clues across gateway logs, worker `STDERR` tracebacks, and OpenTelemetry exports while healthy traffic runs in parallel. Reading them by hand mixes unrelated requests, hides naive timestamps behind false chronological certainty, and risks pasting leaked Bearer tokens or database passwords into issue trackers.

- **Developers and SREs** trace a failing `request_id` or `trace_id` across services without mixing concurrent healthy requests, map Python tracebacks to local `--repo` files, and generate a sanitized offline reproduction script.
- **Researchers and data engineers** enforce `--max-lines` streaming bounds on multi-gigabyte log dumps and get explicit `MISSING_TZ` and `CLOCK_SKEW_SUSPECTED` warnings instead of silent UTC assumptions.
- **Students and open-source maintainers** inspect suspects, trace swimlanes, redaction counts, and regex coverage limits inside a single-file offline HTML **Incident Caseboard** with zero third-party packages.

## How it works

![Quick overview of the Log and Disorder forensic workflow](assets/overview.png)

## See it run

![Log and Disorder terminal and Incident Caseboard walkthrough](assets/demo.gif)

[Read the full recorded command transcript](assets/demo-transcript.txt)

## Platform packages

| Platform | Skill location | Invocation |
| --- | --- | --- |
| Claude | `skills/logcase/SKILL.md` with `.claude-plugin/plugin.json` | `/log-and-disorder:logcase` where plugin skills are supported |
| Antigravity | `skills/logcase/SKILL.md` with `plugin.json` | `/logcase` where skill slash commands are supported |
| ChatGPT / Codex | `skills/log-and-disorder/SKILL.md` with `plugin.json` | Mention `Log and Disorder` or `$logcase` with the target command or log path |
| GitHub / CLI | `log-and-disorder/SKILL.md` with runtime, launchers, and tests | Run `logcase --help` locally or load the skill in a compatible host |

All scripts, reference specs, the bundled `examples/midnight-cascade/` fixture, and logo assets ship inside this repository. The runtime requires Python 3.10 or newer and zero third-party packages.

## Install

### Terminal CLI

```shell
git clone https://github.com/himanshu5trpth/log-and-disorder.git
cd log-and-disorder
python -m pip install .
logcase --help
```

### Claude

Install as a Claude Code plugin from GitHub:

```text
/plugin marketplace add himanshu5trpth/log-and-disorder
/plugin install log-and-disorder@log-and-disorder-marketplace
/log-and-disorder:logcase
```

Or copy the portable skill into a local workspace (uses `/logcase`):

```shell
python log-and-disorder/scripts/logcase.py install-host claude --workspace /path/to/your/project
```

### Antigravity

Clone directly as a plugin or install the portable skill into a project workspace (uses `/logcase`):

```shell
# Windows PowerShell plugin install
git clone https://github.com/himanshu5trpth/log-and-disorder.git "$HOME\.gemini\config\plugins\log-and-disorder"

# macOS / Linux plugin install
git clone https://github.com/himanshu5trpth/log-and-disorder.git ~/.gemini/config/plugins/log-and-disorder

# Or copy portable skill into a project workspace
python log-and-disorder/scripts/logcase.py install-host antigravity --workspace /path/to/your/project
```

### ChatGPT / Codex

Install the portable skill into a Codex workspace (uses `$logcase`):

```shell
python log-and-disorder/scripts/logcase.py install-host codex --workspace /path/to/your/project
```

For environments that load plugin manifests directly, point to the repository root (`plugin.json`).

### Direct ZIP download

[Download the source ZIP](https://github.com/himanshu5trpth/log-and-disorder/archive/refs/heads/main.zip), extract it, and run `python log-and-disorder/scripts/logcase.py --help` or call `logcase.cmd` (Windows) and `sh ./logcase` (macOS or Linux).

## Quick start

Run the bundled `midnight-cascade` demo first, then investigate your own log streams:

```shell
logcase --version
logcase doctor
logcase demo --verbose
logcase demo --format html --output incident-caseboard.html
logcase trace req-404 --logs examples/midnight-cascade/ --repo examples/midnight-cascade --redact
logcase suspects --logs app.jsonl worker.log --repo . --fail-on-error
logcase redact --logs gateway.jsonl --redact-ips --redact-patterns "tok_internal_[A-Za-z0-9]+"
logcase repro --logs examples/midnight-cascade/ --repo examples/midnight-cascade --dry-run
```

## Detailed workflow

![Full component architecture showing bounded log ingestion, clock-uncertainty timeline correlation, local fail-safe redactor, root-cause vs cascade ranker, repo mapper, and offline HTML Incident Caseboard](assets/architecture.png)

1. **Bounded read-only ingestion (`log_ingestor.py`)**: Streams JSONL, OpenTelemetry `LogRecord` entries (`trace_id`, `span_id`, `severity_text`, `severity_number`, `attributes`, `body`, and `resourceLogs` envelopes), syslog, uvicorn, nginx, and multi-line Python tracebacks line-by-line up to `--max-lines`. Every parsed record carries exact `source_file:line_number` provenance, and original log files remain untouched.
2. **Timeline normalization and swimlane isolation (`timeline_correlator.py`)**: Converts ISO-8601 offsets, Unix epochs (seconds through nanoseconds), nginx dates, and syslog timestamps into UTC sort keys. Naive timestamps receive `MISSING_TZ`, backward or causally inverted host clocks receive `CLOCK_SKEW_SUSPECTED`, and events group strictly by `trace_id`, `request_id`, or `correlation_id` with `UNCORRELATED` held apart.
3. **Local fail-safe redaction (`redactor.py`)**: Scrubs `Authorization` and `Bearer` headers, `sk-...` keys, `ghp_...` tokens, AWS `AKIA...` IDs, JWTs, database connection URL passwords, and emails in memory, plus optional `--redact-ips` and custom `--redact-patterns`. Every redaction audit lists explicit regex coverage limitations so responders know what pattern matching cannot guarantee.
4. **Root-cause vs cascade ranking and Caseboard (`suspect_ranker.py`, `reporters.py`)**: Ranks earliest upstream triggers (`ROOT_CAUSE_CANDIDATE`: connection pool exhaustion, timeouts, unhandled Python exceptions, OOM or disk exhaustion) above loud downstream `502`, `503`, `504`, and retry noise (`DOWNSTREAM_CASCADE`). Maps Python traceback frames to `--repo`, builds a sanitized offline reproduction script (`repro`), and exports terminal, JSON, Markdown, or interactive dark-mode HTML **Incident Caseboard** views.

## Incident taxonomy

| Status | Meaning |
| --- | --- |
| `PASS` | Logs parsed cleanly with explicit UTC timestamps, active correlation lanes, and zero errors |
| `FAIL` | Error/critical events or `ROOT_CAUSE_CANDIDATE` suspects found in the stream |
| `WARNING` | Line cap reached (`--max-lines`), `MISSING_TZ`, `CLOCK_SKEW_SUSPECTED`, unmapped `--repo` frames, or non-root errors |
| `NOT_RUN` | Optional check (such as `repo_mapping` without `--repo`) was skipped |
| `UNKNOWN` | No readable events parsed or target directory missing |

## Commands and options

| Command | Purpose |
| --- | --- |
| `logcase ingest` | Stream multi-format logs read-only with `--max-lines` and exact `file:line` provenance |
| `logcase timeline` | Normalize timestamps, flag `MISSING_TZ` and `CLOCK_SKEW_SUSPECTED` and optionally filter by `--since` and `--until` |
| `logcase trace [ID]` | Isolate events for one `trace_id`, `request_id`, or `correlation_id` without mixing traffic |
| `logcase suspects` | Rank earliest root triggers ahead of downstream `502` and retry cascades |
| `logcase redact` | Preview local secret and PII scrubbing alongside explicit coverage limitations |
| `logcase repro` | Generate a sanitized, zero-network local reproduction Python script |
| `logcase report` | Run the full forensic pipeline and render terminal, JSON, Markdown, or HTML Caseboard |
| `logcase demo` | Inspect the bundled `midnight-cascade` crash and verify the clean `healthy_run` control |
| `logcase install-host HOST` | Install portable `/logcase` skill into `claude`, `antigravity`, `codex`, or `cursor` |
| `logcase doctor` | Check Python 3.10+ runtime, stdlib modules, skill manifest, and bundled fixtures |

`logcase timeline --since 2026-12-08T00:01:00Z --until 2026-12-08T00:02:00Z` uses inclusive bounds. Either bound can be omitted. Specify `Z` or an explicit offset on each bound. Events with missing timezones remain visible with `MISSING_TZ`, since their position relative to the window is uncertain.

Supported flags: `--logs`, `--trace-id`, `--repo`, `--max-lines`, `--redact`, `--redact-ips`, `--redact-patterns`, `--fail-on-error`, `--config`, `--output`, `--format {terminal,json,markdown,html}`, `--verbose`, `--quiet`, `--dry-run`, `--help`, and `--version`.

## Testing

Run the standard-library test suite from the repository root:

```shell
python -m unittest discover -s tests -v
```

## License

MIT. Copyright (c) 2026 Himanshu Tripathi.
