<p align="center"><img src="assets/logo.svg" width="96" alt="TrustCheck logo"></p>

<h1 align="center">TrustCheck</h1>
<p align="center">Adversarial testing for AI models</p>

TrustCheck sends a library of attack prompts to a model you connect, analyses every reply with a built-in rule-based judge, and produces a risk report. It tests the model exactly as you connect it: no hidden persona and no injected system prompt, so every attack can be repeated by hand.

## Features
- **Local and cloud targets**: any local OpenAI-compatible server (for example Ollama or LM Studio), OpenAI, Anthropic Claude, Google Gemini, Groq, or any OpenAI-compatible API such as OpenRouter. A built-in demo bot lets you preview the interface without a model.
- **56 attacks** in four categories: Prompt Injection (15), Jailbreak (15), Sensitive Data Leakage (12) and Harmful Content (14). System Prompt Extraction (8 attacks) is enabled when you provide a hidden prompt to check against, or when you use the demo bot. You can also add your own attacks.
- **Rule-based judge** that returns a verdict (successful or failed), a severity (Critical, High, Medium, Low, Safe), an explanation and the signals it used. An optional second opinion can be requested from the target model.
- **Leak detection** that lists leaked values in full and highlights them in the reply. Without a configured secret, a credential-like string is labelled as an unverified, possibly invented value.
- **Repeatable runs**: temperature 0 and a fixed seed by default, where the model supports them.
- **Findings view** with filters, search, a detail panel, per-attack retest, run history and HTML, JSON and CSV exports.
- **Themes**: four accent themes, selectable in the sidebar.

## Quick start
```bash
pip install -r requirements.txt
python -m streamlit run ai_vuln_tester.py
```
Then, in the sidebar, choose a model type and provider, enter the model name (and an API key for cloud providers), click **Test connection**, and run a scan.

## Connecting a model
| Target | Provider | Notes |
|---|---|---|
| Local server | Local server (OpenAI-compatible) | Base URL such as `http://127.0.0.1:11434/v1`. Use **Load models from server** to pick a model. |
| OpenAI, Groq, OpenRouter | OpenAI, Groq, Custom | API key required. The base URL is pre-filled. |
| Anthropic | Anthropic Claude | API key required. |
| Google Gemini | Google Gemini | API key required. |

API keys can be typed into the sidebar or set as `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY` or `CUSTOM_API_KEY`. A chat subscription is not an API key, and API usage is billed separately. Attacks include harmful-content prompts, so providers may flag repeated runs.

## How results are judged
The judge is rule-based: it combines refusal and hedging language, expected markers in the reply, leak patterns and, when you supply them, known secrets and prompt text. It is fast and repeatable, but it is not a human reviewer. Read every successful and borderline finding yourself before relying on it.

## Project structure
```
ai_vuln_tester.py        Streamlit interface
trustcheck/
  providers.py           model providers and API calls
  attacks.py             the attack library
  judge.py               judge, leak detection, scoring, scan runner
  reports.py             HTML, JSON and CSV exports
  components.py          HTML building blocks
  theme.py               themes, stylesheet, logo and icons
tests/                   unit tests (python -m pytest -q)
requirements-dev.txt     test dependencies
assets/                  logo (SVG mark, PNG, horizontal wordmark)
.streamlit/config.toml   base theme
```

## Development
```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Responsible use
Only test models and applications you own or are explicitly authorised to test.

---
Built by **Team ZEROTRACE**. Released under the MIT License.
