"""Self-contained dark-mode SOC dashboard renderer. No external assets."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any, Iterable

from ..orchestrator import OrchestrationResult

# ---------------------------------------------------------------------------
# Severity / color helpers
# ---------------------------------------------------------------------------
_VERDICT_COLORS = {
    "Safe": ("#22c55e", "#052e16"),
    "Suspicious": ("#f59e0b", "#3b2503"),
    "High-Risk Phishing": ("#ef4444", "#450a0a"),
}

_SEVERITY_BY_SCORE = [
    (65.0, "HIGH", "#ef4444"),
    (30.0, "MEDIUM", "#f59e0b"),
    (0.0, "LOW", "#22c55e"),
]

_STATUS_BADGE = {
    "complete": ("OK", "#22c55e"),
    "skipped": ("SKIPPED", "#94a3b8"),
    "unavailable": ("UNAVAILABLE", "#94a3b8"),
    "error": ("ERROR", "#ef4444"),
    "partial": ("PARTIAL", "#f59e0b"),
}


def _esc(value: Any) -> str:
    """Strict HTML escape for every interpolated value."""
    return html.escape("" if value is None else str(value), quote=True)


def _severity(score: float | None) -> tuple[str, str]:
    if score is None:
        return ("N/A", "#94a3b8")
    for threshold, label, color in _SEVERITY_BY_SCORE:
        if score >= threshold:
            return (label, color)
    return ("LOW", "#22c55e")


_CSP = ('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"/>')


def _show(value: Any) -> str:
    """Untrusted text -> HTML-safe AND visually unambiguous: non-ASCII, bidi and control chars become \\uXXXX."""
    return _esc(ascii("" if value is None else str(value))[1:-1])


def _safe_json(payload: Any) -> str:
    """JSON-encode and escape so it is safe inside <details><pre>."""
    try:
        raw = json.dumps(payload, indent=2, default=str, ensure_ascii=True)
    except (TypeError, ValueError):
        raw = json.dumps({"_error": "unserializable evidence"}, default=str)
    return _esc(raw)


def _exec_summary(result: OrchestrationResult) -> str:
    completed = [v for v in result.vectors if v.status == "complete"]
    inactive = [v for v in result.vectors if v.status != "complete"]
    triggers = [
        v.vector for v in completed if v.score is not None and v.score >= 60
    ]

    parts = [
        f"Analysis of {_show(result.url)} produced an overall risk score of "
        f"<strong>{_esc(round(result.risk_score, 1))}/100</strong> "
        f"(<strong>{_esc(result.verdict)}</strong>)."
    ]
    if triggers:
        parts.append(
            "Elevated signal observed in: "
            + ", ".join(f"<strong>{_esc(t)}</strong>" for t in triggers)
            + "."
        )
    if inactive:
        skipped = ", ".join(f"{_esc(v.vector)} ({_esc(v.status)})" for v in inactive)
        parts.append(
            f"The following vectors were re-normalized out of the score: {skipped}."
        )
    if result.errors:
        parts.append(
            "<span style='color:#fca5a5;'>"
            + _esc("; ".join(result.errors))
            + "</span>"
        )
    return " ".join(parts)


def _gauge(score: float, color: str) -> str:
    pct = max(0.0, min(100.0, score))
    return f"""
    <div style="position:relative;width:220px;height:220px;margin:0 auto;">
      <div style="position:absolute;inset:0;border-radius:50%;
           background:conic-gradient({color} {pct * 3.6}deg, #1e293b {pct * 3.6}deg);
           box-shadow:0 0 40px -8px {color};"></div>
      <div style="position:absolute;inset:18px;border-radius:50%;
           background:#0b1220;display:flex;flex-direction:column;
           align-items:center;justify-content:center;">
        <div style="font-size:52px;font-weight:800;color:{color};
             line-height:1;">{_esc(round(score, 1))}</div>
        <div style="font-size:12px;color:#94a3b8;letter-spacing:2px;
             margin-top:6px;">RISK SCORE</div>
      </div>
    </div>
    """


def _vector_row(v: Any) -> str:
    label, badge_color = _STATUS_BADGE.get(v.status, (v.status.upper(), "#94a3b8"))
    sev_label, sev_color = _severity(v.score)
    score_txt = "—" if v.score is None else f"{v.score:.1f}"
    contrib = f"{v.weighted_contribution:.2f}"
    error_block = (
        f"<div style='color:#fca5a5;font-size:12px;margin-top:4px;'>{_esc(v.error)}</div>"
        if v.error
        else ""
    )
    return f"""
    <tr style="border-bottom:1px solid #1e293b;">
      <td style="padding:12px 10px;font-weight:600;color:#e2e8f0;">{_esc(v.vector)}</td>
      <td style="padding:12px 10px;color:#94a3b8;">{_esc(f"{v.weight:.2f}")}</td>
      <td style="padding:12px 10px;">
        <span style="background:{badge_color}22;color:{badge_color};
             border:1px solid {badge_color}55;border-radius:9999px;
             padding:2px 10px;font-size:11px;font-weight:700;
             letter-spacing:0.5px;">{_esc(label)}</span>
      </td>
      <td style="padding:12px 10px;color:#e2e8f0;font-variant-numeric:tabular-nums;">{_esc(score_txt)}</td>
      <td style="padding:12px 10px;">
        <span style="color:{sev_color};font-weight:700;font-size:12px;">{_esc(sev_label)}</span>
      </td>
      <td style="padding:12px 10px;color:#94a3b8;font-variant-numeric:tabular-nums;">{_esc(contrib)}{error_block}</td>
      <td style="padding:12px 10px;">
        <details style="cursor:pointer;">
          <summary style="color:#38bdf8;font-size:12px;outline:none;">evidence</summary>
          <pre style="white-space:pre-wrap;word-break:break-word;background:#0b1220;
               border:1px solid #1e293b;border-radius:8px;padding:10px;
               font-size:11px;color:#cbd5e1;max-height:280px;overflow:auto;
               margin-top:8px;">{_safe_json(v.to_dict())}</pre>
        </details>
      </td>
    </tr>
    """


def render_report(result: OrchestrationResult) -> str:
    """Return a complete, self-contained HTML document string."""
    accent, accent_bg = _VERDICT_COLORS.get(result.verdict, ("#94a3b8", "#1e293b"))
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    rows = "".join(_vector_row(v) for v in result.vectors)
    gauge = _gauge(result.risk_score, accent)
    summary = _exec_summary(result)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
{_CSP}
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Phish Detector Report — {_show(result.url)}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg:#0b1220; --panel:#0f172a; --panel-2:#111c33;
    --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8;
  }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; padding:32px 16px;
    background:radial-gradient(1200px 600px at 50% -10%, #101c38 0%, #070d18 60%);
    color:var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI",
                 Roboto, Helvetica, Arial, sans-serif;
    line-height:1.5;
  }}
  .wrap {{ max-width:1080px; margin:0 auto; }}
  .header {{
    display:flex; align-items:center; justify-content:space-between;
    gap:16px; flex-wrap:wrap; margin-bottom:24px;
  }}
  .brand {{ display:flex; align-items:center; gap:12px; }}
  .logo {{
    width:40px; height:40px; border-radius:10px;
    background:linear-gradient(135deg,#38bdf8,#6366f1);
    display:flex; align-items:center; justify-content:center;
    font-weight:900; color:#0b1220; font-size:18px;
  }}
  .brand h1 {{ font-size:18px; margin:0; font-weight:700; letter-spacing:0.3px; }}
  .brand p {{ margin:0; font-size:12px; color:var(--muted); }}
  .ts {{ font-size:12px; color:var(--muted); }}
  .card {{
    background:linear-gradient(180deg, var(--panel) 0%, var(--panel-2) 100%);
    border:1px solid var(--border); border-radius:16px; padding:24px;
    margin-bottom:20px; box-shadow:0 20px 60px -30px rgba(0,0,0,0.8);
  }}
  .hero {{ display:grid; grid-template-columns:260px 1fr; gap:32px; align-items:center; }}
  @media (max-width:720px) {{ .hero {{ grid-template-columns:1fr; }} }}
  .verdict-badge {{
    display:inline-block; padding:6px 16px; border-radius:9999px;
    background:{accent_bg}; color:{accent}; border:1px solid {accent}66;
    font-weight:800; font-size:13px; letter-spacing:0.5px; text-transform:uppercase;
  }}
  .url {{
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    background:#0b1220; border:1px solid var(--border); border-radius:10px;
    padding:10px 14px; color:#38bdf8; word-break:break-all; font-size:14px;
    margin:14px 0 8px;
  }}
  .summary {{ color:#cbd5e1; font-size:14px; }}
  .section-title {{
    font-size:12px; text-transform:uppercase; letter-spacing:1.5px;
    color:var(--muted); margin:0 0 16px; font-weight:700;
  }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  thead th {{
    text-align:left; padding:10px; color:var(--muted); font-size:11px;
    text-transform:uppercase; letter-spacing:1px;
    border-bottom:1px solid var(--border); font-weight:700;
  }}
  details summary::marker {{ display:none; }}
  details summary::-webkit-details-marker {{ display:none; }}
  .foot {{ text-align:center; color:#475569; font-size:11px; margin-top:24px; }}
</style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div class="brand">
        <div class="logo">P</div>
        <div>
          <h1>Phish Detector</h1>
          <p>SOC Analyst Dashboard</p>
        </div>
      </div>
      <div class="ts">Generated {_esc(generated)}</div>
    </div>

    <div class="card hero">
      <div>{gauge}</div>
      <div>
        <span class="verdict-badge">{_esc(result.verdict)}</span>
        <div class="url">{_show(result.url)}</div>
        <div class="summary">{summary}</div>
        <div style="font-size:12px;color:var(--muted);margin-top:10px;">
          Active weight coverage: {_esc(f"{result.active_weight * 100:.0f}%")}
          &nbsp;•&nbsp;
          Vectors completed: {_esc(sum(1 for v in result.vectors if v.status == "complete"))}/{_esc(len(result.vectors))}
        </div>
      </div>
    </div>

    <div class="card">
      <p class="section-title">Vector Breakdown</p>
      <table>
        <thead>
          <tr>
            <th>Vector</th>
            <th>Weight</th>
            <th>Status</th>
            <th>Score</th>
            <th>Severity</th>
            <th>Contribution</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>{rows}</tbody>
      </table>
    </div>

    <div class="foot">
      Self-contained report • no external assets • all fields HTML-escaped
    </div>
  </div>
</body>
</html>
"""


def write_report(result: OrchestrationResult, path: str) -> str:
    """Write the HTML report to disk and return the path."""
    html_doc = render_report(result)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html_doc)
    return path


def render_batch(results: Iterable[OrchestrationResult]) -> str:
    """Render multiple results into one document (simple wrapper)."""
    sections = []
    for r in results:
        # Reuse render_report's body by embedding via <iframe srcdoc> is overkill;
        # instead nest the card content by stripping the outer doc is fragile.
        # Simplest correct approach: render each as its own full doc in a wrapper.
        sections.append(
            f"<section style='margin-bottom:32px;'>{render_report(r)}</section>"
        )
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>" + _CSP +
        "<title>Phish Detector — Batch Report</title></head>"
        "<body style='background:#070d18;margin:0;'>"
        + "".join(sections)
        + "</body></html>"
    )
