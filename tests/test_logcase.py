"""Zero-dependency unit tests for Log and Disorder (`logcase`)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "src" if (ROOT / "src" / "logcase.py").is_file() else ROOT / "log-and-disorder" / "scripts"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

EXAMPLES_DIR = ROOT / "examples" / "midnight-cascade"
LOGCASE_PY = SRC_DIR / "logcase.py"

from engine.log_ingestor import ingest_logs
from engine.redactor import redact_events
from engine.suspect_ranker import build_report, rank_suspects
from engine.timeline_correlator import correlate_timeline, filter_events_by_trace


class LogcaseForensicsTests(unittest.TestCase):
    def test_interleaved_requests_never_mixed_by_trace_id(self) -> None:
        events, _, _, _ = ingest_logs(
            [
                EXAMPLES_DIR / "gateway.jsonl",
                EXAMPLES_DIR / "worker.log",
                EXAMPLES_DIR / "billing_otel.jsonl",
            ]
        )
        sorted_evs, swimlanes, _, _ = correlate_timeline(events)
        self.assertIn("trace:trace-404-midnight", swimlanes)
        self.assertIn("trace:trace-200-healthy", swimlanes)

        only_404 = filter_events_by_trace(sorted_evs, "req-404")
        self.assertGreaterEqual(len(only_404), 5)
        for ev in only_404:
            self.assertEqual(ev.trace_id, "trace-404-midnight")
            self.assertNotEqual(ev.request_id, "req-200")

        # Uncorrelated lines must stay in UNCORRELATED and never merge into trace lanes
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "mixed.log"
            p.write_text(
                "2026-12-08T00:01:00Z INFO trace_id=t-1 first request\n"
                "2026-12-08T00:01:01Z ERROR orphan failure without trace id\n"
                "2026-12-08T00:01:02Z INFO trace_id=t-2 second request\n",
                encoding="utf-8",
            )
            evs, _, _, _ = ingest_logs([p])
            _, lanes, _, _ = correlate_timeline(evs)
            self.assertEqual(len(lanes["trace:t-1"]), 1)
            self.assertEqual(len(lanes["trace:t-2"]), 1)
            self.assertEqual(len(lanes["UNCORRELATED"]), 1)

    def test_naive_timestamp_flags_missing_tz_and_clock_skew(self) -> None:
        events, _, _, _ = ingest_logs([EXAMPLES_DIR / "gateway.jsonl"])
        sorted_evs, _, ts_status, _ = correlate_timeline(events)
        self.assertEqual(ts_status, "WARNING")
        naive = [e for e in sorted_evs if e.line_number == 2][0]
        self.assertEqual(naive.tz_status, "MISSING_TZ")
        self.assertIn("MISSING_TZ", naive.clock_flags)
        self.assertIn("naive-assumed-UTC", naive.timestamp_utc or "")

        # Causal inversion: 502 logged earlier than upstream trigger -> CLOCK_SKEW_SUSPECTED
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "skew.jsonl"
            p.write_text(
                json.dumps({"timestamp": "2026-12-08T00:01:00.000Z", "level": "ERROR", "trace_id": "t-skew", "message": "502 Bad Gateway"}) + "\n"
                + json.dumps({"timestamp": "2026-12-08T00:01:02.000Z", "level": "ERROR", "trace_id": "t-skew", "message": "DB pool exhausted"}) + "\n",
                encoding="utf-8",
            )
            skew_evs, _, _, _ = ingest_logs([p])
            skew_sorted, _, skew_status, _ = correlate_timeline(skew_evs)
            self.assertEqual(skew_status, "WARNING")
            self.assertIn("CLOCK_SKEW_SUSPECTED", skew_sorted[0].clock_flags)

    def test_secret_and_pii_redaction_and_non_mutation(self) -> None:
        gw_path = EXAMPLES_DIR / "gateway.jsonl"
        wk_path = EXAMPLES_DIR / "worker.log"
        ot_path = EXAMPLES_DIR / "billing_otel.jsonl"
        before_gw = gw_path.read_text(encoding="utf-8")

        events, _, _, _ = ingest_logs([gw_path, wk_path, ot_path])
        # Also inject JWT, AKIA, and custom token in-memory to verify all built-in rules
        events[0].message += " jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345 aws=AKIAIOSFODNN7EXAMPLE custom=acme_secret_998877"
        redacted, summary = redact_events(
            events,
            redact_ips=True,
            redact_patterns=[r"acme_secret_\d+"],
        )
        blob = json.dumps([e.to_dict() for e in redacted])
        for secret in (
            "sk-live-demo9876543210",
            "alice.ops@example.com",
            "SuperSecretDb99",
            "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456",
            "198.51.100.42",
            "eyJhbGciOiJIUzI1NiJ9",
            "AKIAIOSFODNN7EXAMPLE",
            "acme_secret_998877",
        ):
            self.assertNotIn(secret, blob)
        self.assertGreaterEqual(summary.total_redactions, 8)
        self.assertTrue(summary.ips_redacted)
        self.assertGreaterEqual(len(summary.coverage_limitations), 3)
        # Original file untouched
        self.assertEqual(before_gw, gw_path.read_text(encoding="utf-8"))

    def test_first_domino_root_cause_ranks_above_502_cascade_and_maps_repo(self) -> None:
        events, sources, lines_read, truncated = ingest_logs(
            [
                EXAMPLES_DIR / "gateway.jsonl",
                EXAMPLES_DIR / "worker.log",
                EXAMPLES_DIR / "billing_otel.jsonl",
            ]
        )
        sorted_evs, lanes, ts_status, corr_status = correlate_timeline(events)
        redacted, summary = redact_events(sorted_evs)
        report = build_report(
            command="report",
            events=redacted,
            swimlanes=lanes,
            sources=sources,
            total_lines_read=lines_read,
            truncated_by_max_lines=truncated,
            max_lines_limit=None,
            timestamps_status=ts_status,
            correlation_status=corr_status,
            redaction=summary,
            repo_root=EXAMPLES_DIR,
            include_repro=True,
        )
        self.assertEqual(report.status, "FAIL")
        self.assertEqual(report.checks["repo_mapping"], "PASS")
        self.assertEqual(report.suspects[0].role, "ROOT_CAUSE_CANDIDATE")
        self.assertIn("pool exhaustion", report.suspects[0].title.lower())
        roles = [s.role for s in report.suspects]
        self.assertIn("DOWNSTREAM_CASCADE", roles)
        self.assertGreater(roles.index("DOWNSTREAM_CASCADE"), 0)
        # Traceback mapped to service_handler.py
        key_err = [s for s in report.suspects if s.exception_type == "KeyError"]
        self.assertTrue(key_err)
        self.assertIn("service_handler.py", key_err[0].mapped_files)
        self.assertIn("service_handler.py", report.repro_script or "")

    def test_bounded_max_lines_and_clean_control(self) -> None:
        events, _, lines_read, truncated = ingest_logs(
            [EXAMPLES_DIR / "gateway.jsonl", EXAMPLES_DIR / "worker.log"],
            max_lines=3,
        )
        self.assertEqual(lines_read, 3)
        self.assertTrue(truncated)
        self.assertEqual(len(events), 3)

        clean_evs, clean_src, clean_lines, clean_trunc = ingest_logs([EXAMPLES_DIR / "healthy_run.jsonl"])
        clean_sorted, clean_lanes, ts_st, corr_st = correlate_timeline(clean_evs)
        clean_red, clean_sum = redact_events(clean_sorted)
        clean_rep = build_report(
            command="report",
            events=clean_red,
            swimlanes=clean_lanes,
            sources=clean_src,
            total_lines_read=clean_lines,
            truncated_by_max_lines=clean_trunc,
            max_lines_limit=None,
            timestamps_status=ts_st,
            correlation_status=corr_st,
            redaction=clean_sum,
        )
        self.assertEqual(clean_rep.status, "PASS")
        self.assertEqual(clean_rep.suspects, [])

    def test_timeline_window_keeps_uncertain_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "window.jsonl"
            entries = [
                ("2026-12-08T00:00:00Z", "before"),
                ("2026-12-08T02:01:00+02:00", "start"),
                ("2026-12-08T00:02:00Z", "end"),
                ("2026-12-08T00:03:00Z", "after"),
                ("2026-12-08T00:04:00", "zone unknown"),
            ]
            path.write_text("".join(
                json.dumps({"timestamp": stamp, "level": "INFO", "message": message}) + "\n"
                for stamp, message in entries
            ), encoding="utf-8")
            command = [sys.executable, str(LOGCASE_PY), "timeline", "--logs", str(path), "--format", "json"]
            result = subprocess.run(
                command + ["--since", "2026-12-08T00:01:00Z", "--until", "2026-12-08T00:02:00Z"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            events = {event["message"]: event for event in json.loads(result.stdout)["events"]}
            self.assertEqual(set(events), {"start", "end", "zone unknown"})
            self.assertIn("MISSING_TZ", events["zone unknown"]["clock_flags"])

            invalid_windows = [
                ["--since", "2026-12-08T00:01:00"],
                ["--since", "2026-12-08T00:02:00Z", "--until", "2026-12-08T00:01:00Z"],
            ]
            for flags in invalid_windows:
                with self.subTest(flags=flags):
                    result = subprocess.run(command + flags, capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("--since", result.stderr)

    def test_cli_flags_dry_run_fail_on_error_and_formats(self) -> None:
        # --version
        v = subprocess.run([sys.executable, str(LOGCASE_PY), "--version"], capture_output=True, text=True, check=False)
        self.assertEqual(v.returncode, 0)
        self.assertIn("logcase", v.stdout)

        # --dry-run does not create output file
        with tempfile.TemporaryDirectory() as tmp:
            out_html = Path(tmp) / "caseboard.html"
            dr = subprocess.run(
                [
                    sys.executable,
                    str(LOGCASE_PY),
                    "report",
                    "--logs",
                    str(EXAMPLES_DIR / "gateway.jsonl"),
                    "--format",
                    "html",
                    "--output",
                    str(out_html),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dr.returncode, 0)
            self.assertIn("[dry-run]", dr.stdout)
            self.assertFalse(out_html.exists())

            # Real HTML export + --fail-on-error returns exit 1 on incident
            real_run = subprocess.run(
                [
                    sys.executable,
                    str(LOGCASE_PY),
                    "report",
                    "--logs",
                    str(EXAMPLES_DIR / "gateway.jsonl"),
                    str(EXAMPLES_DIR / "worker.log"),
                    "--repo",
                    str(EXAMPLES_DIR),
                    "--format",
                    "html",
                    "--output",
                    str(out_html),
                    "--fail-on-error",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(real_run.returncode, 1)
            self.assertTrue(out_html.is_file())
            html_text = out_html.read_text(encoding="utf-8")
            self.assertIn("Incident Caseboard", html_text)
            self.assertIn("trace-404-midnight", html_text)

            # install-host works cleanly
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            ih = subprocess.run(
                [sys.executable, str(LOGCASE_PY), "install-host", "claude", "--workspace", str(ws_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ih.returncode, 0)
            self.assertTrue((ws_dir / ".claude" / "skills" / "logcase" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
