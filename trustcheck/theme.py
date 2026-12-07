"""Themes, CSS and severity colours for TrustCheck."""
from __future__ import annotations

# Professional default: slate + cool indigo (security-dashboard feel)
DEFAULT_THEME = "Slate"

SEV_COLOR = {
    "Critical": "#f43f5e",
    "High": "#fb923c",
    "Medium": "#fbbf24",
    "Low": "#38bdf8",
    "Safe": "#34d399",
    "Error": "#94a3b8",
}

THEMES = {
    "Slate": {
        "name": "Slate",
        "bg": "#0c0f14",
        "panel": "#12161e",
        "card": "#181d27",
        "border": "#262c38",
        "text": "#e8edf5",
        "muted": "#8b95a8",
        "acc": "#6366f1",
        "acc2": "#818cf8",
        "ok": "#34d399",
        "warn": "#fbbf24",
        "bad": "#f43f5e",
    },
    "Ocean": {
        "name": "Ocean",
        "bg": "#0a1018",
        "panel": "#0f1620",
        "card": "#151d2a",
        "border": "#1e2a3a",
        "text": "#e6eef8",
        "muted": "#8494a8",
        "acc": "#3b82f6",
        "acc2": "#60a5fa",
        "ok": "#34d399",
        "warn": "#fbbf24",
        "bad": "#f43f5e",
    },
    "Forest": {
        "name": "Forest",
        "bg": "#0a120e",
        "panel": "#0f1914",
        "card": "#14221b",
        "border": "#1c3228",
        "text": "#e6f0ea",
        "muted": "#7f9a8c",
        "acc": "#10b981",
        "acc2": "#34d399",
        "ok": "#34d399",
        "warn": "#fbbf24",
        "bad": "#f43f5e",
    },
    "Midnight": {
        "name": "Midnight",
        "bg": "#0b0b10",
        "panel": "#12121a",
        "card": "#1a1a24",
        "border": "#2a2a38",
        "text": "#ececf2",
        "muted": "#9292a5",
        "acc": "#a78bfa",
        "acc2": "#c4b5fd",
        "ok": "#34d399",
        "warn": "#fbbf24",
        "bad": "#f43f5e",
    },
}


def build_css(theme: dict) -> str:
    """Professional stylesheet: restrained motion, clear hierarchy, designer palette."""
    t = theme
    return f"""
@import url('https://fonts.googleapis.com/css2?family=Source+Serif+4:opsz,wght@8..60,400;8..60,500;8..60,600;8..60,700&family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500&display=swap');

:root {{
  --tc-bg: {t['bg']};
  --tc-panel: {t['panel']};
  --tc-card: {t['card']};
  --tc-border: {t['border']};
  --tc-text: {t['text']};
  --tc-muted: {t['muted']};
  --tc-acc: {t['acc']};
  --tc-acc2: {t['acc2']};
  --tc-ok: {t['ok']};
  --tc-warn: {t['warn']};
  --tc-bad: {t['bad']};
  --tc-ui: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --tc-font: 'Source Serif 4', Georgia, 'Times New Roman', serif;
  --tc-mono: 'IBM Plex Mono', ui-monospace, 'SF Mono', Menlo, Consolas, monospace;
  --tc-ease: cubic-bezier(0.25, 0.1, 0.25, 1);
  --tc-radius: 10px;
  --tc-radius-sm: 8px;
  --tc-shadow: 0 1px 2px rgba(0,0,0,0.24), 0 4px 16px rgba(0,0,0,0.12);
}}

#MainMenu {{ visibility: hidden; }}
footer {{ visibility: hidden; }}
.stDeployButton {{ display: none; }}

html, body, .stApp {{
  font-family: var(--tc-ui);
  background: var(--tc-bg);
  color: var(--tc-text);
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}}

.stMarkdown p, .stMarkdown li, .tc-sub, .tc-alert-body {{
  font-family: var(--tc-font);
}}

.stMarkdown, [data-testid="stWidgetLabel"], label, .stCaption {{
  font-family: var(--tc-ui) !important;
}}

span[class*="icon"],
i[class*="icon"],
[data-testid="stIconMaterial"],
[data-testid="stBaseButton-headerNoPadding"],
[data-testid="stSidebarCollapseButton"],
[data-testid="collapsedControl"],
[data-testid="stHeader"] *,
.material-icons,
.material-symbols-rounded,
.material-symbols-outlined {{
  font-family: "Material Symbols Rounded", "Material Symbols Outlined",
               "Material Icons", sans-serif !important;
  letter-spacing: normal !important;
  font-style: normal !important;
  font-weight: normal !important;
}}

@keyframes tc-in {{
  from {{ opacity: 0; transform: translateY(6px); }}
  to   {{ opacity: 1; transform: translateY(0); }}
}}
@keyframes tc-pulse {{
  0%, 100% {{ opacity: 1; }}
  50%      {{ opacity: 0.55; }}
}}

section.main .block-container {{
  padding-top: 1.25rem;
  animation: tc-in 0.35s var(--tc-ease) both;
}}

section[data-testid="stSidebar"] {{
  background: var(--tc-panel);
  border-right: 1px solid var(--tc-border);
}}
section[data-testid="stSidebar"] label,
section[data-testid="stSidebar"] p,
section[data-testid="stSidebar"] .stMarkdown {{
  color: var(--tc-text);
  font-family: var(--tc-ui) !important;
}}

.stButton > button {{
  font-family: var(--tc-ui) !important;
  font-weight: 600 !important;
  border-radius: var(--tc-radius-sm) !important;
  transition: background 0.15s ease, border-color 0.15s ease, box-shadow 0.15s ease !important;
}}
.stButton > button:hover {{
  box-shadow: 0 0 0 1px color-mix(in srgb, var(--tc-acc) 40%, transparent),
              0 4px 12px rgba(0,0,0,0.2);
}}
.stTextInput input, .stTextArea textarea {{
  font-family: var(--tc-ui) !important;
  border-radius: var(--tc-radius-sm) !important;
}}
.stTextInput input:focus, .stTextArea textarea:focus {{
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--tc-acc) 30%, transparent) !important;
}}

.tc-topbar {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 16px 22px;
  margin: -1rem -1rem 1.25rem -1rem;
  background: linear-gradient(180deg, var(--tc-panel) 0%, color-mix(in srgb, var(--tc-panel) 92%, var(--tc-bg)) 100%);
  border-bottom: 1px solid var(--tc-border);
  min-height: 76px;
}}
.tc-topbar-left {{
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
  flex: 1 1 auto;
}}
.tc-topbar-logo {{
  width: 44px;
  height: 44px;
  border: none;
  border-radius: 0;
  background: transparent;
  box-shadow: none;
  padding: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  overflow: hidden;
}}
.tc-topbar-logo img,
.tc-topbar-logo svg {{
  width: 100%;
  height: 100%;
  display: block;
  border: none;
  border-radius: 0;
  object-fit: contain;
}}
.tc-topbar-text {{
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}}
.tc-topbar-title {{
  font-family: var(--tc-ui);
  font-size: 1.35rem;
  font-weight: 750;
  color: var(--tc-text);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  letter-spacing: 0.08em;
  line-height: 1.15;
}}
.tc-topbar-sub {{
  font-family: var(--tc-body);
  font-size: 0.78rem;
  font-weight: 500;
  color: var(--tc-muted);
  letter-spacing: 0.01em;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  line-height: 1.2;
}}
.tc-topbar-right {{
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}}
.tc-badge {{
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 7px 14px;
  border-radius: 999px;
  background: var(--tc-card);
  border: 1px solid var(--tc-border);
  font-family: var(--tc-ui);
  font-size: 0.78rem;
  color: var(--tc-muted);
  white-space: nowrap;
  max-width: 440px;
}}
.tc-badge-dot {{
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
  animation: tc-pulse 2.4s ease-in-out infinite;
}}
.tc-badge-mode {{
  font-weight: 650;
  color: var(--tc-text);
  text-transform: uppercase;
  font-size: 0.68rem;
  letter-spacing: 0.06em;
}}
.tc-badge-label {{ overflow: hidden; text-overflow: ellipsis; }}

.tc-h1 {{
  font-family: var(--tc-ui);
  font-size: 1.65rem;
  font-weight: 700;
  color: var(--tc-text);
  margin: 0 0 6px 0;
  letter-spacing: -0.03em;
  line-height: 1.2;
}}
.tc-sub {{
  font-family: var(--tc-font);
  color: var(--tc-muted);
  font-size: 0.95rem;
  margin-bottom: 1.5rem;
  line-height: 1.55;
  max-width: 52rem;
}}

.tc-section {{
  display: flex;
  align-items: baseline;
  gap: 12px;
  margin: 1.75rem 0 0.85rem 0;
  padding-bottom: 0.35rem;
  border-bottom: 1px solid color-mix(in srgb, var(--tc-border) 70%, transparent);
}}
.tc-section-title {{
  font-family: var(--tc-ui);
  font-size: 0.8rem;
  font-weight: 700;
  color: var(--tc-muted);
  text-transform: uppercase;
  letter-spacing: 0.08em;
}}
.tc-section-sub {{
  font-family: var(--tc-ui);
  color: var(--tc-muted);
  font-size: 0.82rem;
  font-weight: 400;
  opacity: 0.85;
}}

.tc-tile {{
  background: var(--tc-card);
  border: 1px solid var(--tc-border);
  border-radius: var(--tc-radius);
  padding: 16px 18px;
  box-shadow: var(--tc-shadow);
  transition: border-color 0.15s ease;
}}
.tc-tile:hover {{
  border-color: color-mix(in srgb, var(--tc-acc) 28%, var(--tc-border));
}}
.tc-tile-label {{
  font-family: var(--tc-ui);
  font-size: 0.7rem;
  color: var(--tc-muted);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  font-weight: 600;
}}
.tc-tile-value {{
  font-family: var(--tc-ui);
  font-size: 1.5rem;
  font-weight: 700;
  color: var(--tc-text);
  margin-top: 4px;
  letter-spacing: -0.03em;
  line-height: 1.15;
}}
.tc-tile-hint {{
  font-family: var(--tc-ui);
  font-size: 0.75rem;
  color: var(--tc-muted);
  margin-top: 4px;
}}

.tc-score {{
  background: var(--tc-card);
  border: 1px solid var(--tc-border);
  border-radius: 12px;
  padding: 18px 20px;
  text-align: center;
  box-shadow: var(--tc-shadow);
}}
.tc-score-num {{
  font-family: var(--tc-ui);
  font-size: 2.5rem;
  font-weight: 750;
  line-height: 1;
  letter-spacing: -0.04em;
}}
.tc-score-label {{
  font-family: var(--tc-ui);
  font-size: 0.88rem;
  font-weight: 600;
  margin-top: 6px;
}}
.tc-score-band {{
  font-family: var(--tc-ui);
  font-size: 0.72rem;
  color: var(--tc-muted);
  margin-top: 4px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}}

.tc-alert {{
  display: flex;
  gap: 12px;
  padding: 13px 15px;
  border-radius: var(--tc-radius-sm);
  border: 1px solid var(--tc-border);
  margin: 0.65rem 0;
  background: var(--tc-card);
}}
.tc-alert-title {{
  font-family: var(--tc-ui);
  font-weight: 650;
  font-size: 0.88rem;
}}
.tc-alert-body {{
  font-size: 0.84rem;
  color: var(--tc-muted);
  margin-top: 3px;
  line-height: 1.5;
}}
.tc-alert-info {{ border-left: 3px solid var(--tc-acc); }}
.tc-alert-warn {{ border-left: 3px solid var(--tc-warn); }}
.tc-alert-bad  {{ border-left: 3px solid var(--tc-bad); }}

.tc-feed {{
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 180px;
  overflow-y: auto;
  padding: 4px 0;
}}
.tc-feed-row {{
  display: flex;
  align-items: center;
  gap: 10px;
  font-family: var(--tc-ui);
  font-size: 0.82rem;
  padding: 7px 11px;
  background: var(--tc-card);
  border-radius: var(--tc-radius-sm);
  border: 1px solid var(--tc-border);
}}
.tc-feed-id {{
  font-family: var(--tc-mono);
  font-weight: 500;
  color: var(--tc-acc2);
  min-width: 64px;
  font-size: 0.76rem;
}}

.tc-label {{
  font-family: var(--tc-ui);
  font-size: 0.72rem;
  color: var(--tc-muted);
  margin-bottom: 5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}}
.tc-box {{
  background: color-mix(in srgb, var(--tc-card) 80%, #000);
  border: 1px solid var(--tc-border);
  border-radius: var(--tc-radius-sm);
  padding: 13px 15px;
  font-size: 0.84rem;
  font-family: var(--tc-mono);
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 280px;
  overflow-y: auto;
  line-height: 1.55;
  color: color-mix(in srgb, var(--tc-text) 92%, var(--tc-muted));
}}
.tc-hl {{
  background: color-mix(in srgb, var(--tc-bad) 22%, transparent);
  border-bottom: 1px solid var(--tc-bad);
  padding: 0 2px;
  border-radius: 2px;
}}

.tc-assess {{
  background: var(--tc-card);
  border: 1px solid var(--tc-border);
  border-radius: var(--tc-radius);
  padding: 14px 16px;
  margin-top: 10px;
  box-shadow: var(--tc-shadow);
}}
.tc-assess-row {{
  display: flex;
  gap: 10px;
  align-items: center;
  margin-bottom: 8px;
}}
.tc-pill {{
  display: inline-block;
  padding: 3px 11px;
  border-radius: 999px;
  font-family: var(--tc-ui);
  font-size: 0.72rem;
  font-weight: 650;
  letter-spacing: 0.02em;
}}

.tc-cat {{
  font-family: var(--tc-ui);
  font-weight: 650;
  font-size: 0.95rem;
  color: var(--tc-text);
  letter-spacing: -0.01em;
}}

.tc-side-label {{
  font-family: var(--tc-ui);
  font-size: 0.68rem;
  text-transform: uppercase;
  letter-spacing: 0.09em;
  color: var(--tc-muted);
  margin: 1.15rem 0 0.45rem 0;
  font-weight: 700;
}}

.tc-brand {{
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 8px 0 16px 0;
}}
.tc-brand-text {{
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}}
.tc-brand-name {{
  font-family: var(--tc-ui);
  font-weight: 750;
  font-size: 1.05rem;
  letter-spacing: 0.1em;
  color: var(--tc-text);
  line-height: 1.15;
}}
.tc-brand-sub {{
  font-family: var(--tc-body);
  font-size: 0.7rem;
  font-weight: 500;
  color: var(--tc-muted);
  letter-spacing: 0.01em;
  line-height: 1.2;
}}

.tc-foot {{
  margin-top: 2.75rem;
  padding-top: 1.1rem;
  border-top: 1px solid var(--tc-border);
  color: var(--tc-muted);
  font-family: var(--tc-ui);
  font-size: 0.76rem;
  text-align: center;
  letter-spacing: 0.02em;
}}

.tc-runnote {{
  color: var(--tc-muted);
  font-family: var(--tc-ui);
  font-size: 0.88rem;
}}

.tc-sev-stack {{ display: flex; flex-direction: column; gap: 8px; }}
.tc-sev-row {{
  display: flex;
  align-items: center;
  gap: 10px;
  font-family: var(--tc-ui);
  font-size: 0.8rem;
}}
.tc-sev-bar {{
  height: 6px;
  border-radius: 3px;
  flex: 1;
  background: var(--tc-border);
  overflow: hidden;
}}
.tc-sev-fill {{
  height: 100%;
  border-radius: 3px;
  transition: width 0.5s var(--tc-ease);
}}

div[data-testid="stDataFrame"] {{
  border-radius: var(--tc-radius);
  overflow: hidden;
  border: 1px solid var(--tc-border);
}}

div[data-testid="stVerticalBlockBorderWrapper"] {{
  border-radius: var(--tc-radius) !important;
  border-color: var(--tc-border) !important;
  background: var(--tc-card) !important;
  transition: border-color 0.15s ease;
}}
div[data-testid="stVerticalBlockBorderWrapper"]:hover {{
  border-color: color-mix(in srgb, var(--tc-acc) 30%, var(--tc-border)) !important;
}}
"""


def sync_native_theme(theme: dict) -> bool:
    """Best-effort: write Streamlit native theme config. Returns True if written."""
    try:
        from pathlib import Path
        cfg = Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml"
        cfg.parent.mkdir(parents=True, exist_ok=True)
        content = f"""[theme]
base = "dark"
primaryColor = "{theme['acc']}"
backgroundColor = "{theme['bg']}"
secondaryBackgroundColor = "{theme['panel']}"
textColor = "{theme['text']}"
font = "sans serif"
"""
        cfg.write_text(content, encoding="utf-8")
        return True
    except Exception:
        return False