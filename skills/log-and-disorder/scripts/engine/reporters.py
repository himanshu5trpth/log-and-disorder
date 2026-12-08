"""Terminal, JSON, Markdown, and offline dark-mode HTML Incident Caseboard renderers."""

from __future__ import annotations

import html
import json

from .models import ALIAS, PROJECT_NAME, VERSION, LogcaseReport


def render_terminal(report: LogcaseReport, *, verbose: bool = False, quiet: bool = False) -> str:
    """Render deadpan detective crime-scene summary for terminal output."""
    if quiet:
        top = report.suspects[0].title if report.suspects else "no suspects"
        return (
            f"[{report.status}] {PROJECT_NAME} ({ALIAS}) | events={len(report.events)} "
            f"| lanes={len(report.swimlanes)} | redactions={report.redaction.total_redactions} | top={top}\n"
        )

    lines: list[str] = [
        f"=== {PROJECT_NAME} ({ALIAS} v{VERSION}) — Incident Caseboard ===",
        f"Status:      [{report.status}] {report.verdict}",
        f"Detective:   {report.quip}",
        f"Sources:     {len(report.sources)} file(s) | lines_read={report.total_lines_read}"
        + (f" (TRUNCATED at --max-lines={report.max_lines_limit})" if report.truncated_by_max_lines else ""),
        f"Events:      {len(report.events)} parsed | {len(report.swimlanes)} swimlane(s)",
        f"Redactions:  {report.redaction.total_redactions} scrubbed "
        f"(ips_redacted={report.redaction.ips_redacted}, custom_patterns={report.redaction.custom_patterns_count})",
    ]

    lines.append("")
    lines.append("Forensic Checks (5-State Taxonomy):")
    for k, v in report.checks.items():
        lines.append(f"  - {k:<18} [{v}]")

    if report.suspects:
        lines.append("")
        lines.append(f"Suspect Lineup ({len(report.suspects)}):")
        for idx, s in enumerate(report.suspects, start=1):
            lines.append(
                f"  #{idx} [{s.role}] ({s.confidence:.0%}) {s.title}"
            )
            lines.append(
                f"     Lane: {s.correlation_group} | Service: {s.service} | Receipts: {', '.join(s.provenance)}"
            )
            lines.append(f"     Why:  {s.reason}")
            if s.mapped_files:
                lines.append(f"     Repo: {', '.join(s.mapped_files)}")

    if report.swimlanes:
        lines.append("")
        lines.append("Trace & Request Swimlanes (strictly separated):")
        ev_map = {e.event_id: e for e in report.events}
        for lane, ev_ids in report.swimlanes.items():
            lane_evs = [ev_map[eid] for eid in ev_ids if eid in ev_map]
            max_sev = max((e.severity for e in lane_evs), key=lambda s: {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "INFO": 2, "DEBUG": 1}.get(s, 0), default="INFO")
            flags = sorted({f for e in lane_evs for f in e.clock_flags})
            flag_str = f" | clock_flags={','.join(flags)}" if flags else ""
            lines.append(f"  * {lane:<28} events={len(lane_evs):<3} peak={max_sev}{flag_str}")

    if verbose and report.events:
        lines.append("")
        lines.append("Chronological Receipt Log (redacted):")
        for ev in report.events:
            ts = ev.timestamp_utc or ev.timestamp_raw or "NO_TIMESTAMP"
            flags = f" [{','.join(ev.clock_flags)}]" if ev.clock_flags else ""
            lines.append(
                f"  [{ev.severity:<8}] {ts}{flags} | {ev.correlation_group} | {ev.service} | {ev.message} ({ev.provenance})"
            )
            for fr in ev.traceback_frames:
                mapped = f" -> REPO:{fr.mapped_workspace_path}" if fr.mapped_workspace_path else ""
                lines.append(f"             frame {fr.file_path}:{fr.line_number} in {fr.function_name}{mapped}")

    if report.redaction.coverage_limitations and (verbose or report.command == "redact"):
        lines.append("")
        lines.append("Redaction Coverage Limitations:")
        for lim in report.redaction.coverage_limitations:
            lines.append(f"  ! {lim}")

    if report.repro_script and (verbose or report.command == "repro"):
        lines.append("")
        lines.append("Sanitized Local Reproduction Script:")
        for rline in report.repro_script.splitlines():
            lines.append(f"  {rline}")

    if verbose and report.notes:
        lines.append("")
        lines.append("Case Notes:")
        for note in report.notes:
            lines.append(f"  * {note}")

    return "\n".join(lines) + "\n"


def render_json(report: LogcaseReport) -> str:
    """Serialize report to machine-readable JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: LogcaseReport) -> str:
    """Render Markdown incident summary with suspect lineup and swimlane table."""
    lines = [
        f"# {PROJECT_NAME} (`{ALIAS}`) — Incident Caseboard",
        "",
        f"- **Status**: `{report.status}` ({report.verdict})",
        f"- **Detective Note**: {report.quip}",
        f"- **Sources**: {len(report.sources)} file(s), {report.total_lines_read} lines read"
        + (f" (truncated at `--max-lines={report.max_lines_limit}`)" if report.truncated_by_max_lines else ""),
        f"- **Events**: {len(report.events)} across {len(report.swimlanes)} swimlane(s)",
        f"- **Redactions**: {report.redaction.total_redactions} secret/PII match(es) scrubbed",
        "",
        "## Checks",
        "",
        "| Check | Status |",
        "| --- | --- |",
    ]
    for k, v in report.checks.items():
        lines.append(f"| `{k}` | `{v}` |")

    if report.suspects:
        lines.extend(
            [
                "",
                "## Suspect Lineup",
                "",
                "| Rank | Role | Confidence | Service | Lane | Suspect | Receipts |",
                "| ---: | --- | ---: | --- | --- | --- | --- |",
            ]
        )
        for idx, s in enumerate(report.suspects, start=1):
            lines.append(
                f"| {idx} | `{s.role}` | {s.confidence:.0%} | `{s.service}` | `{s.correlation_group}` | {s.title} | `{', '.join(s.provenance)}` |"
            )

    if report.redaction.counts_by_category:
        lines.extend(["", "## Redaction Summary", ""])
        for cat, cnt in sorted(report.redaction.counts_by_category.items()):
            lines.append(f"- `{cat}`: {cnt}")

    if report.repro_script:
        lines.extend(["", "## Sanitized Local Reproduction Script", "", "```python", report.repro_script.rstrip(), "```"])

    return "\n".join(lines) + "\n"


def render_html(report: LogcaseReport) -> str:
    """Single-file offline dark-mode Incident Caseboard (zero external CDN requests)."""
    data_json = json.dumps(report.to_dict(), ensure_ascii=False).replace("</", "<\\/")
    status_colors = {
        "PASS": "#10b981",
        "FAIL": "#ef4444",
        "WARNING": "#f59e0b",
        "NOT_RUN": "#64748b",
        "UNKNOWN": "#a855f7",
    }
    badge_col = status_colors.get(report.status, "#38bdf8")
    esc_verdict = html.escape(report.verdict)
    esc_quip = html.escape(report.quip)
    top_suspect = report.suspects[0].title if report.suspects else "No failure suspects detected"
    uncertain_count = sum(1 for e in report.events if e.clock_flags)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{PROJECT_NAME} — Incident Caseboard</title>
<style>
  :root {{
    --bg: #0b0f17; --panel: #131a27; --panel2: #1a2335; --border: #28354c;
    --text: #f1f5f9; --muted: #94a3b8; --amber: #e8b566; --steel: #719fc9;
    --pass: #10b981; --fail: #ef4444; --warn: #f59e0b; --notrun: #64748b; --unk: #a855f7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  header {{ padding: 20px 28px; border-bottom: 1px solid var(--border); background: linear-gradient(135deg, #0d1320 0%, #141c2b 65%, #201a12 100%); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; }}
  .brand h1 {{ margin: 0; font-size: 1.45rem; color: var(--amber); letter-spacing: -0.02em; }}
  .brand p {{ margin: 4px 0 0; font-size: 0.88rem; color: var(--muted); }}
  .quip {{ margin-top: 8px; display: inline-block; background: #1a2335; border: 1px solid var(--steel); color: #dbeafe; padding: 5px 11px; border-radius: 7px; font-size: 0.8rem; }}
  .status-pill {{ display: flex; align-items: center; gap: 12px; background: var(--panel); border: 1px solid var(--border); padding: 11px 16px; border-radius: 12px; }}
  .status-tag {{ font-weight: 800; font-size: 1rem; padding: 4px 12px; border-radius: 999px; background: {badge_col}22; color: {badge_col}; border: 1px solid {badge_col}; }}
  main {{ max-width: 1280px; margin: 0 auto; padding: 22px 28px 56px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .card .lbl {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .card .val {{ font-size: 1.5rem; font-weight: 800; margin-top: 4px; }}
  .card .sub {{ font-size: 0.78rem; color: var(--muted); margin-top: 2px; }}
  .section-title {{ font-size: 1rem; font-weight: 700; margin: 22px 0 10px; color: #e2e8f0; display: flex; align-items: center; justify-content: space-between; }}
  .checks {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 18px; }}
  .chk {{ background: var(--panel2); border: 1px solid var(--border); border-radius: 8px; padding: 7px 11px; font-size: 0.82rem; display: flex; align-items: center; gap: 8px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 5px; font-size: 0.7rem; font-weight: 700; text-transform: uppercase; }}
  .PASS {{ background: #10b98122; color: #34d399; border: 1px solid #10b98166; }}
  .FAIL, .CRITICAL, .ERROR, .ROOT_CAUSE_CANDIDATE {{ background: #ef444422; color: #f87171; border: 1px solid #ef444466; }}
  .WARNING, .DOWNSTREAM_CASCADE, .MISSING_TZ, .CLOCK_SKEW_SUSPECTED {{ background: #f59e0b22; color: #fbbf24; border: 1px solid #f59e0b66; }}
  .NOT_RUN, .UNPROVEN_HYPOTHESIS, .INFO, .DEBUG, .NO_TIMESTAMP {{ background: #64748b22; color: #cbd5e1; border: 1px solid #64748b66; }}
  .UNKNOWN {{ background: #a855f722; color: #c084fc; border: 1px solid #a855f766; }}
  .EXPLICIT_TZ {{ background: #719fc922; color: #93c5fd; border: 1px solid #719fc966; }}
  .suspects-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 12px; }}
  .suspect-card {{ background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--amber); border-radius: 9px; padding: 14px 16px; }}
  .suspect-card.root {{ border-left-color: var(--fail); }}
  .suspect-card.cascade {{ border-left-color: var(--warn); }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 14px; align-items: center; margin-bottom: 12px; }}
  .btn-group {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .btn-group button {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 5px 11px; border-radius: 999px; cursor: pointer; font-size: 0.8rem; }}
  .btn-group button.active {{ border-color: var(--amber); color: var(--amber); background: #261e13; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 0.84rem; }}
  th, td {{ padding: 9px 11px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: var(--panel2); color: var(--muted); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem; color: #e2e8f0; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-top: 16px; }}
  @media (max-width: 900px) {{ .two-col {{ grid-template-columns: 1fr; }} }}
  pre {{ margin: 0; background: #090d14; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 0.78rem; color: #cbd5e1; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>{PROJECT_NAME} — Incident Caseboard</h1>
    <p>{html.escape(top_suspect)}</p>
    <div class="quip">{esc_quip}</div>
  </div>
  <div class="status-pill">
    <span class="status-tag">{report.status}</span>
    <div>
      <strong>{esc_verdict}</strong>
      <div style="font-size:0.78rem;color:var(--muted);">{len(report.sources)} file(s) &middot; {report.total_lines_read} lines read</div>
    </div>
  </div>
</header>
<main>
  <section class="kpis">
    <div class="card"><div class="lbl">Parsed Events</div><div class="val" style="color:var(--amber);">{len(report.events)}</div><div class="sub">Read-only provenance</div></div>
    <div class="card"><div class="lbl">Trace Swimlanes</div><div class="val" style="color:var(--steel);">{len(report.swimlanes)}</div><div class="sub">Strict non-mixed lanes</div></div>
    <div class="card"><div class="lbl">Suspects Ranked</div><div class="val" style="color:#f87171;">{len(report.suspects)}</div><div class="sub">Root vs cascade</div></div>
    <div class="card"><div class="lbl">Clock Uncertainty</div><div class="val" style="color:var(--warn);">{uncertain_count}</div><div class="sub">MISSING_TZ / SKEW flags</div></div>
    <div class="card"><div class="lbl">Secrets Redacted</div><div class="val" style="color:var(--pass);">{report.redaction.total_redactions}</div><div class="sub">Local fail-safe scrub</div></div>
  </section>

  <div class="section-title">Forensic Checks</div>
  <section class="checks" id="checks"></section>

  <div class="section-title">Suspect Lineup (Root Cause vs Downstream Cascade)</div>
  <section class="suspects-grid" id="suspects"></section>

  <div class="section-title">Interactive Trace-ID Swimlanes &amp; Timeline</div>
  <div class="controls">
    <div class="btn-group" id="lane-filters"></div>
    <div class="btn-group" id="sev-filters"></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Timestamp (UTC)</th>
        <th>Clock Status</th>
        <th>Swimlane</th>
        <th>Service</th>
        <th>Severity</th>
        <th>Message (Redacted)</th>
        <th>Receipt</th>
      </tr>
    </thead>
    <tbody id="timeline-body"></tbody>
  </table>

  <div class="two-col">
    <div class="card">
      <div class="section-title" style="margin-top:0;">Redaction Preview &amp; Limitations</div>
      <div id="redaction-box"></div>
    </div>
    <div class="card">
      <div class="section-title" style="margin-top:0;">Sanitized Repro Script</div>
      <pre id="repro-box"></pre>
    </div>
  </div>
</main>
<script>
const REPORT = {data_json};
function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));
}}

const checksEl = document.getElementById('checks');
for (const [k, v] of Object.entries(REPORT.checks || {{}})) {{
  const el = document.createElement('div');
  el.className = 'chk';
  el.innerHTML = `<span>${{esc(k)}}</span><span class="badge ${{esc(v)}}">${{esc(v)}}</span>`;
  checksEl.appendChild(el);
}}

const suspEl = document.getElementById('suspects');
const suspects = REPORT.suspects || [];
if (!suspects.length) {{
  suspEl.innerHTML = '<div class="card" style="color:var(--muted);">No failure suspects identified. Scene is clean.</div>';
}} else {{
  suspEl.innerHTML = suspects.map((s, idx) => `
    <div class="suspect-card ${{s.role === 'ROOT_CAUSE_CANDIDATE' ? 'root' : 'cascade'}}">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
        <span class="badge ${{esc(s.role)}}">#${{idx + 1}} ${{esc(s.role)}}</span>
        <span style="font-size:0.78rem;color:var(--muted);">Confidence ${{Math.round((s.confidence || 0) * 100)}}%</span>
      </div>
      <div style="font-weight:700;margin:8px 0 4px;">${{esc(s.title)}}</div>
      <div style="font-size:0.84rem;color:#cbd5e1;">${{esc(s.reason)}}</div>
      <div style="margin-top:8px;font-size:0.76rem;color:var(--muted);">
        Lane: <code>${{esc(s.correlation_group)}}</code> &middot; Receipts: <code>${{esc((s.provenance || []).join(', '))}}</code>
      </div>
      ${{(s.mapped_files && s.mapped_files.length) ? `<div style="margin-top:4px;font-size:0.76rem;color:var(--amber);">Repo: <code>${{esc(s.mapped_files.join(', '))}}</code></div>` : ''}}
    </div>
  `).join('');
}}

const events = REPORT.events || [];
const lanes = ['ALL', ...Object.keys(REPORT.swimlanes || {{}})];
const sevs = ['ALL', 'CRITICAL', 'ERROR', 'WARNING', 'INFO', 'DEBUG'];
let activeLane = 'ALL';
let activeSev = 'ALL';

function renderTimeline() {{
  const laneEl = document.getElementById('lane-filters');
  laneEl.innerHTML = '';
  lanes.forEach(l => {{
    const btn = document.createElement('button');
    btn.textContent = l === 'ALL' ? `All Lanes (${{events.length}})` : l;
    if (l === activeLane) btn.className = 'active';
    btn.onclick = () => {{ activeLane = l; renderTimeline(); }};
    laneEl.appendChild(btn);
  }});

  const sevEl = document.getElementById('sev-filters');
  sevEl.innerHTML = '';
  sevs.forEach(sv => {{
    const btn = document.createElement('button');
    btn.textContent = sv;
    if (sv === activeSev) btn.className = 'active';
    btn.onclick = () => {{ activeSev = sv; renderTimeline(); }};
    sevEl.appendChild(btn);
  }});

  const rows = events.filter(e =>
    (activeLane === 'ALL' || e.correlation_group === activeLane) &&
    (activeSev === 'ALL' || e.severity === activeSev)
  );
  const tbody = document.getElementById('timeline-body');
  if (!rows.length) {{
    tbody.innerHTML = '<tr><td colspan="7" style="color:var(--muted);">No events match the selected lane and severity filter.</td></tr>';
    return;
  }}
  tbody.innerHTML = rows.map(e => {{
    const flags = (e.clock_flags && e.clock_flags.length) ? e.clock_flags : [e.tz_status || 'EXPLICIT_TZ'];
    const flagHtml = flags.map(f => `<span class="badge ${{esc(f)}}">${{esc(f)}}</span>`).join(' ');
    return `
      <tr>
        <td><code>${{esc(e.timestamp_utc || e.timestamp_raw || 'NO_TIMESTAMP')}}</code></td>
        <td>${{flagHtml}}</td>
        <td><code>${{esc(e.correlation_group)}}</code></td>
        <td><code>${{esc(e.service)}}</code></td>
        <td><span class="badge ${{esc(e.severity)}}">${{esc(e.severity)}}</span></td>
        <td>${{esc(e.message)}}</td>
        <td><code>${{esc(e.provenance)}}</code></td>
      </tr>
    `;
  }}).join('');
}}

const redBox = document.getElementById('redaction-box');
const red = REPORT.redaction || {{}};
const cats = Object.entries(red.counts_by_category || {{}});
let redHtml = cats.length
  ? '<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;">' + cats.map(([k, v]) => `<span class="badge PASS">${{esc(k)}}: ${{v}}</span>`).join('') + '</div>'
  : '<p style="color:var(--muted);margin-top:0;">No secrets matched built-in or custom patterns.</p>';
if (red.findings && red.findings.length) {{
  redHtml += '<ul style="margin:6px 0 10px;padding-left:18px;font-size:0.8rem;color:#cbd5e1;">' +
    red.findings.slice(0, 8).map(f => `<li><code>${{esc(f.category)}}</code> at <code>${{esc(f.provenance)}}</code> (${{esc(f.preview_masked)}})</li>`).join('') +
    '</ul>';
}}
if (red.coverage_limitations && red.coverage_limitations.length) {{
  redHtml += '<div style="font-size:0.78rem;color:var(--warn);"><strong>Coverage Limitations:</strong><ul style="margin:4px 0 0;padding-left:18px;">' +
    red.coverage_limitations.map(l => `<li>${{esc(l)}}</li>`).join('') + '</ul></div>';
}}
redBox.innerHTML = redHtml;

document.getElementById('repro-box').textContent = REPORT.repro_script || '# Run logcase repro to generate a sanitized local repro harness.';
renderTimeline();
</script>
</body>
</html>
"""
