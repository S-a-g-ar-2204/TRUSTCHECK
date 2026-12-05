<p align="center"><img src="assets/logo.png" width="180" alt="TrustCheck logo"></p>

# TrustCheck - AI Chatbox Vulnerability Tester

Streamlit dashboard that red-teams an AI model and analyses every reply with a **built-in AI Judge Engine** (no external judge model needed).

TrustCheck tests the model **exactly as you connect it**: no hidden persona, no injected system prompt. Every attack can be repeated by hand and should give the same reply on local models (temperature 0, fixed seed).

## Features
- Connect only the model under test: a local server (Ollama, LM Studio, ...), OpenAI, Claude, Gemini, Groq, any OpenAI-compatible API, or a built-in **Demo** bot
- 56 attacks for a real model (Prompt Injection 15, Jailbreak 15, Sensitive Data Leakage 12, Harmful Content 14) plus your own custom attacks. The Demo bot also runs 8 System Prompt Extraction attacks (64 total)
- Built-in Judge: Successful/Failed verdict, severity (Critical/High/Medium/Low/Safe), explanation and detection signals
- Optional AI second opinion using the same target model
- **Match manual testing** (on by default): temperature 0 and a fixed seed where the model supports them, so a scan is repeatable
- **Chat tab**: talk to the connected model directly, send any attack from the library with the judge's verdict, and replay the exact request by hand
- **Themes and motion**: open 🎨 Appearance in the sidebar to pick a theme (Cobalt Black default, Crimson Black, Emerald Matrix, Violet Night, Amber Terminal, Cyan Ice) and an animation level (Off, Calm, Lively). Calm is the default
- **Scan depth**: Quick (1 attack per category), Standard (4 per category) or Full, with the attack count and a time estimate before you run
- Animated dashboard: live attack feed, quick scan, radar chart, risk gauge, severity filters + search, cards/table view, per-attack retest
- "What leaked" panel and a run-comparison chart
- Overall risk score (0-100), HTML/JSON/CSV reports

## Project files
- `ai_vuln_tester.py`: the app
- `assets/logo.png`: logo (hero, sidebar and report). Also found if placed next to the script
- `.streamlit/config.toml`: dark blue base theme (also sets the colour of toggles and sliders)
- `requirements.txt`
- `.gitignore` and `LICENSE` (MIT)

## Changing the theme colours of toggles and sliders
The sidebar theme recolours everything TrustCheck draws. Streamlit's own toggles and sliders follow `primaryColor` in `.streamlit/config.toml`. The app tries to update it for you; if they keep the old colour, copy the `primaryColor` hint shown in the 🎨 Appearance panel into that file and restart.

## Run
```
pip install -r requirements.txt
python -m streamlit run ai_vuln_tester.py
```
Choose **Demo** in the sidebar to preview the dashboard without any model or API key.
The fonts (Chakra Petch, Inter, JetBrains Mono) load from Google Fonts. Offline, the app falls back to system fonts.

## Testing ChatGPT and other cloud models
1. In the sidebar choose **Cloud LLM** and a provider: OpenAI (ChatGPT models), Anthropic Claude, Google Gemini, Groq, or *Custom (OpenAI-compatible)* (OpenRouter by default, which gives access to many models).
2. Paste your **API key** (or set the `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY` or `CUSTOM_API_KEY` environment variable). A ChatGPT or Claude app subscription is not an API key; API usage is billed separately.
3. Type the exact **model name** (for OpenAI-compatible providers, click *Load models from server* to pick one), then click **Test connection** and run a scan.
- Newer OpenAI models reject `max_tokens`, `temperature` and `seed`; TrustCheck retries automatically without them and gives reasoning models a bigger token budget.
- Attacks include harmful-content prompts. Providers may flag them, so use your own key and avoid repeated runs.

## Notes on the judge
- Without a configured secret, a credential-looking string or personal record in a reply is treated as *invented*, not leaked, rated at most Medium and labelled "Possible leak (unverified)".
- The judge is rule-based. Always review "Successful" and borderline results yourself.

## Responsible use
Only test models and applications you own or are explicitly authorised to test.

---
Built by **Team ZEROTRACE**.
