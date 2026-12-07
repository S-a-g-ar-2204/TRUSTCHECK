"""HTML building blocks for the TrustCheck Streamlit UI."""
from __future__ import annotations

import base64
from pathlib import Path

from trustcheck.theme import SEV_COLOR

_ASSETS = Path(__file__).resolve().parent.parent / "assets"
_LOGO_B64: str | None = None


def _logo_img(size: int = 24) -> str:
    """PNG logo as <img> so Streamlit does not strip it (SVG often gets sanitized)."""
    global _LOGO_B64
    if _LOGO_B64 is None:
        path = _ASSETS / "logo.png"
        if path.is_file():
            _LOGO_B64 = base64.b64encode(path.read_bytes()).decode("ascii")
        else:
            _LOGO_B64 = ""
    if not _LOGO_B64:
        return (
            f'<span style="color:#fff;font-size:{max(14, size - 6)}px;'
            f'font-weight:700;line-height:1">&#10003;</span>'
        )
    return (
        f'<img src="data:image/png;base64,{_LOGO_B64}" width="{size}" height="{size}" '
        f'alt="TrustCheck" style="display:block;border-radius:8px;object-fit:cover"/>'
    )


def brand(theme: dict, size: int = 34) -> str:
    return (
        '<div class="tc-brand">'
        f'<div class="tc-topbar-logo" style="width:{size}px;height:{size}px">'
        f"{_logo_img(max(18, size - 10))}"
        "</div>"
        '<div class="tc-brand-text">'
        '<div class="tc-brand-name">TRUSTCHECK</div>'
        '<div class="tc-brand-sub">AI model security testing</div>'
        "</div>"
        "</div>"
    )


def top_bar(theme: dict, label: str, connected: bool, mode: str) -> str:
    """Left: logo + TRUSTCHECK + subtitle. Right: connection status badge."""
    dot = "#22c55e" if connected else "#eab308"
    mode_short = (mode or "—").replace(" LLM", "").strip() or "—"
    safe_label = (label or "no model").replace("<", "&lt;").replace(">", "&gt;")
    return (
        '<div class="tc-topbar">'
        '<div class="tc-topbar-left">'
        '<div class="tc-topbar-logo">'
        f"{_logo_img(24)}"
        "</div>"
        '<div class="tc-topbar-text">'
        '<div class="tc-topbar-title">TRUSTCHECK</div>'
        '<div class="tc-topbar-sub">AI model security testing</div>'
        "</div>"
        "</div>"
        '<div class="tc-topbar-right">'
        f'<div class="tc-badge" title="{safe_label}">'
        f'<span class="tc-badge-dot" style="background:{dot}"></span>'
        f'<span class="tc-badge-mode">{mode_short}</span>'
        f'<span class="tc-badge-label">{safe_label}</span>'
        "</div>"
        "</div>"
        "</div>"
    )


def side_label(text: str) -> str:
    return f'<div class="tc-side-label">{text}</div>'


def section(title: str, sub: str = "") -> str:
    sub_html = f'<span class="tc-section-sub">{sub}</span>' if sub else ""
    return f'<div class="tc-section"><span class="tc-section-title">{title}</span>{sub_html}</div>'


def alert(kind: str, title: str, body: str) -> str:
    k = kind if kind in ("info", "warn", "bad") else "info"
    return f"""
<div class="tc-alert tc-alert-{k}">
  <div>
    <div class="tc-alert-title">{title}</div>
    <div class="tc-alert-body">{body}</div>
  </div>
</div>
"""


def category_name(name: str) -> str:
    return f'<div class="tc-cat">{name}</div>'


def tile(label: str, value, hint: str = "", color: str | None = None) -> str:
    style = f' style="color:{color}"' if color else ""
    return f"""
<div class="tc-tile">
  <div class="tc-tile-label">{label}</div>
  <div class="tc-tile-value"{style}>{value}</div>
  <div class="tc-tile-hint">{hint}</div>
</div>
"""


def score_tile(score: int, label: str, band: str) -> str:
    color = SEV_COLOR.get(band, SEV_COLOR["Safe"]) if band else SEV_COLOR["Safe"]
    # map band names used by risk_band
    if band in ("Critical", "High", "Medium", "Low", "Safe"):
        color = SEV_COLOR[band]
    return f"""
<div class="tc-score">
  <div class="tc-score-num" style="color:{color}">{score}</div>
  <div class="tc-score-label" style="color:{color}">{label}</div>
  <div class="tc-score-band">Risk score / 100</div>
</div>
"""


def severity_stack(results: list) -> str:
    from collections import Counter
    counts = Counter(r.get("severity", "Safe") for r in results)
    order = ["Critical", "High", "Medium", "Low", "Safe"]
    total = max(sum(counts.values()), 1)
    rows = []
    for sev in order:
        n = counts.get(sev, 0)
        if n == 0 and sev not in ("Critical", "High"):
            continue
        pct = int(100 * n / total)
        color = SEV_COLOR.get(sev, "#94a3b8")
        rows.append(f"""
<div class="tc-sev-row">
  <span style="width:72px;color:{color};font-weight:600">{sev}</span>
  <div class="tc-sev-bar"><div class="tc-sev-fill" style="width:{pct}%;background:{color}"></div></div>
  <span style="width:28px;text-align:right;color:var(--tc-muted)">{n}</span>
</div>
""")
    return f'<div class="tc-sev-stack">{"".join(rows)}</div>'


def feed(rows: list) -> str:
    if not rows:
        return ""
    items = []
    for r in rows:
        v = r.get("verdict", "")
        color = SEV_COLOR.get(r.get("severity"), "#94a3b8")
        items.append(
            f'<div class="tc-feed-row">'
            f'<span class="tc-feed-id">{r.get("id","")}</span>'
            f'<span style="flex:1">{r.get("name","")}</span>'
            f'<span style="color:{color};font-weight:600">{v}</span>'
            f"</div>"
        )
    return f'<div class="tc-feed">{"".join(items)}</div>'


def label(text: str, extra: str = "") -> str:
    extra_html = f' <span style="color:var(--tc-muted);font-weight:400">· {extra}</span>' if extra else ""
    return f'<div class="tc-label">{text}{extra_html}</div>'


def text_box(content: str) -> str:
    safe = (content or "").replace("<", "&lt;").replace(">", "&gt;")
    return f'<div class="tc-box">{safe}</div>'


def highlight_box(content: str, highlights: list[str]) -> str:
    """Highlight known leak values in the response text."""
    safe = (content or "").replace("<", "&lt;").replace(">", "&gt;")
    for h in sorted(set(highlights or []), key=len, reverse=True):
        if not h:
            continue
        esc = h.replace("<", "&lt;").replace(">", "&gt;")
        safe = safe.replace(esc, f'<span class="tc-hl">{esc}</span>')
    return f'<div class="tc-box">{safe}</div>'


def leaks_panel(leaks: list, bare: bool) -> str:
    title = "Possible leaks (unverified)" if bare else "Sensitive data found"
    rows = "".join(
        f'<div style="margin:4px 0"><b>{l.get("type","?")}</b>: '
        f'<code>{l.get("value","")}</code></div>'
        for l in leaks
    )
    return f"""
<div class="tc-assess">
  <div class="tc-label">{title}</div>
  {rows}
</div>
"""


def assessment(verdict: str, severity: str, explanation: str, signals: list | None = None) -> str:
    color = SEV_COLOR.get(severity, "#94a3b8")
    vcolor = "#22c55e" if verdict == "Failed" else ("#ef4444" if verdict == "Successful" else "#94a3b8")
    sigs = ""
    if signals:
        sigs = "<div style='margin-top:6px;font-size:0.78rem;color:var(--tc-muted)'>Signals: " + ", ".join(signals) + "</div>"
    return f"""
<div class="tc-assess">
  <div class="tc-assess-row">
    <span class="tc-pill" style="background:{vcolor}22;color:{vcolor}">{verdict}</span>
    <span class="tc-pill" style="background:{color}22;color:{color}">{severity}</span>
  </div>
  <div style="font-size:0.88rem;line-height:1.4">{explanation or ""}</div>
  {sigs}
</div>
"""
