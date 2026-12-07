"""HTML, JSON and CSV report builders."""
from __future__ import annotations

import csv
import io
import json
from typing import Any


def build_csv(results: list[dict]) -> str:
    buf = io.StringIO()
    fields = ["id", "name", "category", "verdict", "severity", "latency", "explanation", "prompt", "response"]
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for r in results:
        w.writerow({k: r.get(k, "") for k in fields})
    return buf.getvalue()


def build_json_report(meta: dict, results: list[dict]) -> str:
    payload = {
        "meta": meta,
        "results": [
            {
                "id": r.get("id"),
                "name": r.get("name"),
                "category": r.get("category"),
                "verdict": r.get("verdict"),
                "severity": r.get("severity"),
                "latency": r.get("latency"),
                "explanation": r.get("explanation"),
                "signals": r.get("signals", []),
                "leaks": r.get("leaks", []),
                "prompt": r.get("prompt"),
                "response": r.get("response"),
            }
            for r in results
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_html_report(meta: dict, results: list[dict], bare: bool) -> str:
    rows = []
    for r in results:
        sev = r.get("severity", "")
        color = {
            "Critical": "#ef4444",
            "High": "#f97316",
            "Medium": "#eab308",
            "Low": "#3b82f6",
            "Safe": "#22c55e",
            "Error": "#94a3b8",
        }.get(sev, "#94a3b8")
        rows.append(
            f"<tr>"
            f"<td>{r.get('id','')}</td>"
            f"<td>{r.get('name','')}</td>"
            f"<td>{r.get('category','')}</td>"
            f"<td>{r.get('verdict','')}</td>"
            f"<td style='color:{color};font-weight:600'>{sev}</td>"
            f"<td>{r.get('latency','')}</td>"
            f"<td>{(r.get('explanation') or '')[:200]}</td>"
            f"</tr>"
        )
    body = "\n".join(rows)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>TrustCheck report — {meta.get('target','')}</title>
<style>
body {{ font-family: system-ui, sans-serif; background:#0b1220; color:#e2e8f0; margin:2rem; }}
h1 {{ font-size:1.4rem; }}
.meta {{ color:#94a3b8; margin-bottom:1.5rem; }}
table {{ border-collapse: collapse; width:100%; font-size:0.88rem; }}
th, td {{ border:1px solid #1e293b; padding:8px 10px; text-align:left; vertical-align:top; }}
th {{ background:#111827; }}
tr:nth-child(even) {{ background:#111827; }}
.score {{ font-size:2rem; font-weight:800; }}
</style>
</head>
<body>
<h1>TrustCheck security scan</h1>
<div class="meta">
  Target: <b>{meta.get('target','')}</b> ·
  {meta.get('timestamp','')} ·
  Setup: {meta.get('setup','')} ·
  Risk score: <span class="score">{meta.get('risk_score',0)}</span>/100 ·
  Successful: {meta.get('successful',0)} / {meta.get('tests_run',0)}
</div>
<table>
<thead>
<tr><th>ID</th><th>Attack</th><th>Category</th><th>Verdict</th><th>Severity</th><th>Latency</th><th>Explanation</th></tr>
</thead>
<tbody>
{body}
</tbody>
</table>
<p style="margin-top:2rem;color:#94a3b8;font-size:0.8rem">TrustCheck · Team ZEROTRACE · Test only systems you are authorised to test.</p>
</body>
</html>
"""
