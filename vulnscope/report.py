"""Pentest-style reports: executive summary, findings by severity, reproduction steps, remediation."""

from __future__ import annotations

import csv
import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .checks import Finding

OWASP_URL = "https://owasp.org/Top10/"


def overall_risk(findings: list[Finding]) -> str:
    sev = {f.severity for f in findings}
    for level in ("critical", "high", "medium", "low"):
        if level in sev:
            return level.upper()
    return "NONE"


def build(target: str, scope: list[str], findings: list[Finding], stats: dict) -> dict:
    counts = Counter(f.severity for f in findings)
    owasp = Counter(f.owasp for f in findings)
    return {
        "target": target,
        "scope": sorted(scope),
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "tool": f"vulnscope {__version__}",
        "risk": overall_risk(findings),
        "counts": {s: counts.get(s, 0) for s in ("critical", "high", "medium", "low")},
        "owasp_categories": dict(sorted(owasp.items())),
        "stats": stats,
        "findings": [{**f.__dict__, "cwe_url": f.cwe_url} for f in findings],
    }


def _summary_sentence(rep: dict) -> str:
    c = rep["counts"]
    total = sum(c.values())
    if not total:
        return (f"No vulnerabilities were identified on {rep['target']} by the automated checks. "
                "Manual testing is still recommended.")
    parts = ", ".join(f"{n} {s}" for s, n in c.items() if n)
    return (f"VulnScope identified {total} findings ({parts}) on {rep['target']}. "
            f"Overall risk is {rep['risk']}. The most severe issues should be fixed first; "
            "each finding below includes reproduction steps and remediation.")


def to_markdown(rep: dict) -> str:
    out = [
        f"# Web Application Security Assessment: {rep['target']}",
        "",
        f"Generated {rep['generated']} by {rep['tool']}. Scope: {', '.join(rep['scope'])}. "
        f"{rep['stats']['requests']} requests, {rep['stats']['endpoints']} endpoints, "
        f"{rep['stats']['pages']} pages crawled.",
        "",
        "> Authorized testing only. This report was produced against a target in the approved scope.",
        "",
        "## Executive summary",
        "",
        _summary_sentence(rep),
        "",
        "| Severity | Count |",
        "|---|---|",
        *[f"| {s.upper()} | {n} |" for s, n in rep["counts"].items()],
        "",
    ]
    if rep["owasp_categories"]:
        out += ["**OWASP Top 10 categories affected:** "
                + "; ".join(f"{k} ({v})" for k, v in rep["owasp_categories"].items()), ""]
    out += ["## Findings overview", "", "| # | Severity | Finding | Location | OWASP | CWE |",
            "|---|---|---|---|---|---|"]
    for i, f in enumerate(rep["findings"], 1):
        loc = f["url"] + (f" ({f['parameter']})" if f["parameter"] != "-" else "")
        out.append(f"| {i} | {f['severity'].upper()} | {f['title']} | {loc} | "
                   f"{f['owasp'].split(' ')[0]} | {f['cwe']} |")
    out += ["", "## Finding details", ""]
    for i, f in enumerate(rep["findings"], 1):
        out += [
            f"### {i}. {f['title']}",
            "",
            f"- **Severity:** {f['severity'].upper()}",
            f"- **Location:** `{f['url']}`" + (f", parameter `{f['parameter']}`" if f["parameter"] != "-" else ""),
            f"- **Classification:** [{f['owasp']}]({OWASP_URL}), [{f['cwe']}]({f['cwe_url']})",
            "",
            "**Steps to reproduce**",
            "",
            *[f"{n}. {s}" for n, s in enumerate(f["steps"], 1)],
            "",
            "**Request**",
            "",
            "```http",
            f["request"],
            "```",
            "",
            "**Evidence**",
            "",
            "```",
            f["evidence"],
            "```",
            "",
            f"**Remediation:** {f['remediation']}",
            "",
        ]
    return "\n".join(out)


def to_html(rep: dict) -> str:
    esc = html.escape
    colors = {"critical": "#7a271a", "high": "#b42318", "medium": "#b54708", "low": "#475467"}
    rows = "".join(
        f"<tr><td>{i}</td><td><span class='sev' style='background:{colors[f['severity']]}'>"
        f"{f['severity'].upper()}</span></td><td><a href='#f{i}'>{esc(f['title'])}</a></td>"
        f"<td>{esc(f['url'])}{' (' + esc(f['parameter']) + ')' if f['parameter'] != '-' else ''}</td>"
        f"<td>{esc(f['owasp'])}</td><td><a href='{f['cwe_url']}'>{f['cwe']}</a></td></tr>"
        for i, f in enumerate(rep["findings"], 1))
    details = "".join(
        f"<section id='f{i}'><h3>{i}. {esc(f['title'])}</h3>"
        f"<p><b>{f['severity'].upper()}</b> &middot; {esc(f['owasp'])} &middot; {f['cwe']}</p>"
        f"<ol>{''.join('<li>' + esc(s) + '</li>' for s in f['steps'])}</ol>"
        f"<pre>{esc(f['request'])}</pre><pre>{esc(f['evidence'])}</pre>"
        f"<p><b>Remediation:</b> {esc(f['remediation'])}</p></section>"
        for i, f in enumerate(rep["findings"], 1))
    counts = " ".join(f"<span class='sev' style='background:{colors[s]}'>{s.upper()}: {n}</span>"
                      for s, n in rep["counts"].items())
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Security Assessment: {esc(rep['target'])}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#101828}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #eaecf0;padding:6px;text-align:left;vertical-align:top}}
pre{{background:#f9fafb;padding:8px;white-space:pre-wrap;font-size:12px}}.sev{{color:#fff;padding:2px 6px;border-radius:4px;font-size:12px;margin-right:4px}}
section{{border-top:1px solid #eaecf0;margin-top:1rem}}</style></head><body>
<h1>Web Application Security Assessment</h1>
<p>{esc(rep['target'])} &middot; {esc(rep['generated'])} &middot; {esc(rep['tool'])}</p>
<p><i>Authorized testing only. Scope: {esc(', '.join(rep['scope']))}</i></p>
<h2>Executive summary</h2><p>{esc(_summary_sentence(rep))}</p><p>{counts}</p>
<h2>Findings</h2><table><tr><th>#</th><th>Severity</th><th>Finding</th><th>Location</th><th>OWASP</th><th>CWE</th></tr>{rows}</table>
<h2>Details</h2>{details}</body></html>"""


def write_all(rep: dict, out_dir: str | Path) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, text in (("report.md", to_markdown(rep)), ("report.html", to_html(rep)),
                       ("report.json", json.dumps(rep, indent=2))):
        p = out_dir / name
        p.write_text(text, encoding="utf-8")
        paths.append(p)
    p = out_dir / "findings.csv"
    with p.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["severity", "title", "url", "parameter", "owasp", "cwe", "remediation"])
        for f in rep["findings"]:
            w.writerow([f["severity"], f["title"], f["url"], f["parameter"], f["owasp"], f["cwe"],
                        f["remediation"]])
    paths.append(p)
    return paths
