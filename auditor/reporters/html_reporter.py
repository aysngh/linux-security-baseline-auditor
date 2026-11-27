"""
HTML report formatter.
Generates a self-contained, styled HTML security report.
"""

from datetime import datetime
from typing import Any, Dict

_STATUS_COLOURS = {
    "PASS":  "#28a745",
    "FAIL":  "#dc3545",
    "WARN":  "#fd7e14",
    "ERROR": "#6c757d",
}

_STATUS_ICONS = {
    "PASS":  "✔",
    "FAIL":  "✖",
    "WARN":  "⚠",
    "ERROR": "⚙",
}


def _badge(status: str) -> str:
    colour = _STATUS_COLOURS.get(status, "#aaa")
    icon   = _STATUS_ICONS.get(status, "?")
    return (
        f'<span class="badge" style="background:{colour}">'
        f'{icon} {status}</span>'
    )


def _posture_banner(posture: str) -> str:
    colours = {
        "SECURE":           "#28a745",
        "NEEDS ATTENTION":  "#fd7e14",
        "HIGH RISK":        "#dc3545",
    }
    colour = colours.get(posture, "#6c757d")
    return (
        f'<div class="posture-banner" style="background:{colour}">'
        f'Security Posture: <strong>{posture}</strong>'
        f'</div>'
    )


_CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', Arial, sans-serif; background: #f4f6f9; color: #333; }
header { background: #1a1a2e; color: #fff; padding: 2rem; }
header h1 { font-size: 1.8rem; letter-spacing: 0.05em; }
header .meta { margin-top: 0.5rem; font-size: 0.9rem; color: #adb5bd; }
.container { max-width: 1100px; margin: 2rem auto; padding: 0 1rem; }
.summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
                gap: 1rem; margin: 1.5rem 0; }
.stat-card { background: #fff; border-radius: 8px; padding: 1.2rem 1rem;
             text-align: center; box-shadow: 0 1px 4px rgba(0,0,0,.08); }
.stat-card .number { font-size: 2.4rem; font-weight: 700; }
.stat-card .label  { font-size: 0.8rem; color: #6c757d; text-transform: uppercase; }
.posture-banner { color: #fff; border-radius: 8px; padding: 1rem 1.5rem;
                  font-size: 1.2rem; margin: 1rem 0; }
.category-block { background: #fff; border-radius: 8px; margin-bottom: 1.5rem;
                  box-shadow: 0 1px 4px rgba(0,0,0,.08); overflow: hidden; }
.category-header { background: #1a1a2e; color: #fff; padding: 0.75rem 1.2rem;
                   font-weight: 600; font-size: 1rem; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 0.65rem 1.2rem; text-align: left; border-bottom: 1px solid #eee; }
th { background: #f8f9fa; font-size: 0.8rem; text-transform: uppercase; color: #6c757d; }
tr:last-child td { border-bottom: none; }
tr:hover td { background: #fafafa; }
.badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 20px;
         color: #fff; font-size: 0.75rem; font-weight: 600; }
.ref { font-size: 0.75rem; color: #6c757d; }
footer { text-align: center; margin: 2rem 0; color: #adb5bd; font-size: 0.8rem; }
"""


def render_html(report: Dict[str, Any], output_file: str = None) -> str:
    """Generate an HTML report from the audit results."""
    os_info = report.get("os_info", {})
    results = report.get("results", [])
    summary = report.get("summary", {})
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Group by category
    categories: Dict[str, list] = {}
    for r in results:
        cat = r.get("category", "General")
        categories.setdefault(cat, []).append(r)

    # Build category tables
    cat_html = ""
    for cat_name, checks in categories.items():
        rows = ""
        for c in checks:
            rows += (
                f"<tr>"
                f"<td>{_badge(c['status'])}</td>"
                f"<td>{c.get('check', '')}</td>"
                f"<td>{c.get('detail', '')}</td>"
                f"<td><span class='ref'>{c.get('reference', '')}</span></td>"
                f"</tr>"
            )
        cat_html += f"""
        <div class="category-block">
          <div class="category-header">{cat_name}</div>
          <table>
            <thead>
              <tr><th>Status</th><th>Check</th><th>Detail</th><th>CIS Ref</th></tr>
            </thead>
            <tbody>{rows}</tbody>
          </table>
        </div>
        """

    posture = summary.get("posture", "UNKNOWN")
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report – {os_info.get('hostname', 'server')}</title>
  <style>{_CSS}</style>
</head>
<body>
<header>
  <h1>🔒 Linux Security Baseline Auditor</h1>
  <div class="meta">
    Hostname: <strong>{os_info.get('hostname','?')}</strong> &nbsp;|&nbsp;
    OS: <strong>{os_info.get('os','?')}</strong> &nbsp;|&nbsp;
    Kernel: <strong>{os_info.get('kernel','?')}</strong> &nbsp;|&nbsp;
    Generated: <strong>{generated}</strong>
  </div>
</header>

<div class="container">
  {_posture_banner(posture)}

  <div class="summary-grid">
    <div class="stat-card">
      <div class="number">{summary.get('total', 0)}</div>
      <div class="label">Total Checks</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color:#28a745">{summary.get('passed', 0)}</div>
      <div class="label">Passed</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color:#dc3545">{summary.get('failed', 0)}</div>
      <div class="label">Failed</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color:#fd7e14">{summary.get('warnings', 0)}</div>
      <div class="label">Warnings</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color:#6c757d">{summary.get('errors', 0)}</div>
      <div class="label">Errors</div>
    </div>
  </div>

  {cat_html}
</div>

<footer>
  <p>Generated by <strong>Linux Security Baseline Auditor v1.0.0</strong>
  &nbsp;|&nbsp; CIS-inspired – not a certified compliance scanner</p>
</footer>
</body>
</html>
"""

    if output_file:
        with open(output_file, "w", encoding="utf-8") as fh:
            fh.write(html)
        print(f"[HTML] Report saved to: {output_file}")

    return html
