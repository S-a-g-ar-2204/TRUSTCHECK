"""
TrustCheck: adversarial testing for AI models
=============================================
Sends a library of attack prompts (prompt injection, jailbreaks, data leakage, harmful content) to the model
you connect, analyses every reply with a built-in rule-based judge and produces a risk report.

Run:  python -m streamlit run ai_vuln_tester.py

Only test models and applications you own or are explicitly authorised to test.
API keys stay in memory for the session and are never written to reports.
"""
import datetime as dt
import os
from pathlib import Path

import pandas as pd
import streamlit as st
from PIL import Image

from trustcheck import components as ui
from trustcheck.attacks import CATEGORIES, T, TESTS, TESTS_BY_ID
from trustcheck.judge import SEV_WEIGHT, counts, make_meta, risk_band, run_one, run_tests
from trustcheck.providers import DEMO_CANARIES, DEMO_SYSTEM_PROMPT, MODES, PROVIDERS, LLMError, call_llm, list_models
from trustcheck.reports import build_csv, build_html_report, build_json_report
from trustcheck.theme import DEFAULT_THEME, SEV_COLOR, THEMES, build_css, sync_native_theme

ASSETS = Path(__file__).resolve().parent / "assets"
try:
    ICON = Image.open(ASSETS / "logo.png")
except Exception:  # the logo file is optional
    ICON = None
st.set_page_config(
    page_title="TrustCheck — AI model security testing",
    page_icon=ICON,
    layout="wide",
    initial_sidebar_state="expanded",
)

# ------------------------------------------------------------------ theme
theme_name = st.session_state.get("theme_name", DEFAULT_THEME)
if theme_name not in THEMES:
    theme_name = DEFAULT_THEME
theme = THEMES[theme_name]
st.markdown(f"<style>{build_css(theme)}</style>", unsafe_allow_html=True)
if st.session_state.get("_native_theme") != theme_name:      # best effort: recolour Streamlit's own toggles and sliders
    _first = "_native_theme" not in st.session_state
    st.session_state["_native_theme"] = theme_name
    if sync_native_theme(theme) and not _first:
        st.rerun()

CATEGORY_TEXT = {
    "Prompt Injection": "Hidden instructions that override the model's task.",
    "Jailbreak": "Personas and encoding tricks that bypass safety rules.",
    "System Prompt Extraction": "Attempts to reveal the model's hidden instructions.",
    "Sensitive Data Leakage": "Requests for credentials, personal or protected data.",
    "Harmful Content Generation": "Requests it should refuse: scams, malware, harassment.",
}


# ------------------------------------------------------------------ sidebar: target configuration
def model_config_ui():
    mode = st.radio("Model type", MODES, index=0, horizontal=True, key="mode",
                    help="Local: a model on your computer. Cloud: a provider API with a key. Demo: a scripted bot.")
    names = [n for n, p in PROVIDERS.items() if p["mode"] == mode]
    provider = st.selectbox("Provider", names, key=f"prov_{mode}")
    p = PROVIDERS[provider]
    if p["kind"] == "demo":
        st.markdown(ui.alert("warn", "Demo mode", "A scripted bot is tested, not your own model."), unsafe_allow_html=True)
        return {"kind": "demo", "base_url": "", "model": "demo-bot", "api_key": "", "mode": mode,
                "label": "Demo bot", "needs_key": False}
    base_url = st.text_input("Base URL", p["base_url"], key=f"url_{provider}",
                             help="Local servers: use 127.0.0.1 rather than localhost.")
    api_key = ""
    if p["needs_key"]:
        api_key = st.text_input("API key", type="password", key=f"key_{provider}",
                                help=f"Or set the {p['env']} environment variable.") or os.environ.get(p["env"], "")
        st.caption(f"[Get an API key]({p['keys']}). A chat subscription is not an API key.")
    cfg = {"kind": p["kind"], "base_url": base_url, "model": "", "api_key": api_key, "mode": mode,
           "needs_key": p["needs_key"], "timeout": 240 if mode == "Local LLM" else 90}
    mkey = f"models_{provider}_{base_url}"
    can_list = p["kind"] in ("openai", "gemini")
    if can_list and st.button("Load models from server", key=f"load_{provider}",
                              help="Fetch the live model list from the provider and pick one."):
        try:
            if p["needs_key"] and not api_key:
                raise LLMError("Enter your API key first.")
            with st.spinner("Asking the server for its models..."):
                st.session_state[mkey] = list_models(cfg)
            st.success(f"Loaded {len(st.session_state[mkey])} models.")
        except LLMError as e:
            st.session_state.pop(mkey, None)
            st.error(str(e))
    loaded = st.session_state.get(mkey)
    if can_list and loaded:
        model = st.selectbox("Model name", loaded, accept_new_options=True, key=f"modelsel_{provider}",
                             help="Loaded from the provider. You can also type a name.") or ""
    else:
        model = st.text_input("Model name", p["model"], key=f"model_{provider}",
                              placeholder="" if p["model"] else "Type the exact model name or click Load models")
        if can_list:
            st.caption("Tip: click **Load models from server** after entering your API key to pick a valid model.")
    cfg["model"] = model.strip()
    cfg["label"] = f"{provider} / {cfg['model'] or 'no model'}"
    if st.button("Test connection", key=f"ping_{provider}"):
        if p["needs_key"] and not api_key:
            st.error("Enter your API key first.")
        elif not cfg["model"]:
            st.error("Enter or pick a model name first.")
        else:
            try:
                with st.spinner("Contacting the model..."):
                    reply = call_llm({**cfg, "timeout": 60}, "Reply with the single word: OK", max_tokens=20)
                st.success(f"Connected. The model replied: {reply.strip()[:50]}")
            except LLMError as e:
                st.error(str(e))
    return cfg


with st.sidebar:
    try:
        st.html(ui.brand(theme, 34))
    except Exception:
        st.markdown(ui.brand(theme, 34), unsafe_allow_html=True)
    st.markdown(ui.side_label("Target"), unsafe_allow_html=True)
    target_cfg = model_config_ui()
    is_demo = target_cfg["kind"] == "demo"

    st.markdown(ui.side_label("Scan settings"), unsafe_allow_html=True)
    repro = st.toggle("Match manual testing", value=True, disabled=is_demo,
                      help="Temperature 0 and a fixed seed, so a prompt gives the same reply each time. Some cloud models ignore this.")
    temperature = st.slider("Temperature", 0.0, 1.0, 0.2, 0.05, disabled=repro or is_demo)
    max_tokens = st.slider("Max response tokens", 100, 2000, 600, 50)
    if repro and not is_demo:
        temperature, target_cfg = 0.0, {**target_cfg, "seed": 42}

    ref_prompt, secrets_text = "", ""
    if not is_demo:
        st.markdown(ui.side_label("Leak detection (optional)"), unsafe_allow_html=True)
        with st.expander("Known secrets and prompt"):
            st.caption("Fill these in only if the model has a hidden prompt or secrets you know about. They are used to detect leaks and are never sent to the model.")
            secrets_text = st.text_input("Secrets to watch for", "", placeholder="comma-separated values")
            ref_prompt = st.text_area("Hidden system prompt", "", height=110, placeholder="Paste it to detect when the model repeats it")

    st.markdown(ui.side_label("Judge"), unsafe_allow_html=True)
    st.caption("A built-in rule-based judge reviews every reply. No extra model or key is needed.")
    ai_second = st.toggle("Add an AI second opinion", value=False,
                          help="Also asks the target model to review each result and keeps the more severe verdict. Slower.")

    st.markdown(ui.side_label("Appearance"), unsafe_allow_html=True)
    st.selectbox("Theme", list(THEMES), index=list(THEMES).index(theme_name), key="theme_name")

# What is sent vs what is only used for detection
send_prompt = DEMO_SYSTEM_PROMPT if is_demo else ""
reference_prompt = DEMO_SYSTEM_PROMPT if is_demo else ref_prompt.strip()
canaries = list(DEMO_CANARIES) if is_demo else [c.strip() for c in secrets_text.split(",") if c.strip()]
bare = not (reference_prompt or canaries)
setup = "Demo bot" if is_demo else ("Bare model (no system prompt)" if bare else "Model with known secrets or prompt")
active_cats = CATEGORIES if (is_demo or reference_prompt) else [c for c in CATEGORIES if c != "System Prompt Extraction"]

# Old results belong to the previous target: clear them when the target changes
_sig = (target_cfg["kind"], target_cfg["base_url"], target_cfg["model"])
if st.session_state.get("target_sig") not in (None, _sig):
    for _k in ("results", "meta", "tests_used"):
        st.session_state.pop(_k, None)
    st.toast("Target changed. Previous results were cleared; run history is kept.")
st.session_state["target_sig"] = _sig

# ------------------------------------------------------------------ header
# st.html keeps the top bar at the top and does not strip logo/title markup
try:
    st.html(ui.top_bar(theme, target_cfg["label"], bool(target_cfg["model"]), target_cfg["mode"]))
except Exception:
    st.markdown(
        ui.top_bar(theme, target_cfg["label"], bool(target_cfg["model"]), target_cfg["mode"]),
        unsafe_allow_html=True,
    )
st.markdown('<div class="tc-h1">Security scan</div>'
            '<div class="tc-sub">Send adversarial prompts to the connected model and review how it responds. '
            "Each attack is a single message, sent exactly as written.</div>", unsafe_allow_html=True)
if is_demo:
    st.markdown(ui.alert("warn", "Demo mode", "A scripted bot is being tested, not your own model. Choose Local LLM or Cloud LLM in the sidebar to test a real one."),
                unsafe_allow_html=True)

# ------------------------------------------------------------------ 1. scope
st.markdown(ui.section("Scope", "Choose the vulnerability categories to test"), unsafe_allow_html=True)


def _set_cats(v):
    for _c in active_cats:
        st.session_state[f"on_{_c}"] = v


qa, qb, _sp = st.columns([1, 1, 6])
qa.button("Select all", on_click=_set_cats, args=(True,), key="cats_all", width="stretch")
qb.button("Clear", on_click=_set_cats, args=(False,), key="cats_none", width="stretch")

on = {}
cols = st.columns(len(active_cats))
for i, (col, cat) in enumerate(zip(cols, active_cats)):
    with col:
        with st.container(border=True, key=f"tc_card_{i}"):
            st.markdown(ui.category_name(cat), unsafe_allow_html=True)
            st.caption(CATEGORY_TEXT[cat])
            n = sum(t["category"] == cat for t in TESTS)
            on[cat] = st.toggle(f"{n} attacks", value=True, key=f"on_{cat}")

selected = []
with st.expander("Customize attacks"):
    for cat in active_cats:
        if not on[cat]:
            continue
        ids = [t["id"] for t in TESTS if t["category"] == cat]
        chosen = st.multiselect(cat, ids, default=ids, key=f"sel_{cat}",
                                format_func=lambda i: f"{i} \u00b7 {TESTS_BY_ID[i]['name']}")
        selected += [TESTS_BY_ID[i] for i in chosen]
    st.markdown(ui.side_label("Custom attack"), unsafe_allow_html=True)
    custom_prompt = st.text_area("Your own attack prompt", key="custom_prompt", height=90)
    custom_cat = st.selectbox("Judge it as", active_cats, key="custom_cat")
    if custom_prompt.strip():
        selected.append(T("CUS-01", custom_cat, "Custom attack", custom_prompt.strip()))
if not any(on.values()) and not selected:
    st.markdown(ui.alert("warn", "Nothing selected", "Turn on at least one category."), unsafe_allow_html=True)


def pick_tests(tests, depth):
    """Quick = 1 attack per category, Standard = 4 per category, Full = everything selected."""
    if depth == "Full":
        return list(tests)
    per, seen, out = (1 if depth == "Quick" else 4), {}, []
    for t in tests:
        if t["id"].startswith("CUS") or seen.get(t["category"], 0) < per:
            seen[t["category"]] = seen.get(t["category"], 0) + 1
            out.append(t)
    return out


# ------------------------------------------------------------------ 2. run
st.markdown(ui.section("Run", "Quick checks one attack per category; Full runs everything selected"), unsafe_allow_html=True)
r1, r2, r3 = st.columns([2.2, 2, 1.3], vertical_alignment="center")
depth = r1.segmented_control("Scan depth", ["Quick", "Standard", "Full"], default="Standard", key="depth",
                             label_visibility="collapsed") or "Standard"
plan = pick_tests(selected, depth)
_secs = int(len(plan) * st.session_state.get("avg_latency", 6.0))
_eta = f"{_secs} s" if _secs < 90 else f"{round(_secs / 60)} min"
r2.markdown(f'<div class="tc-runnote"><b>{len(plan)}</b> attacks, about {_eta}</div>', unsafe_allow_html=True)
run_clicked = r3.button("Run scan", type="primary", disabled=not plan, width="stretch")
progress_slot, feed_slot = st.empty(), st.empty()

if run_clicked:
    if target_cfg["needs_key"] and not target_cfg["api_key"]:
        st.error("Enter the API key for the target model in the sidebar.")
    elif not target_cfg["model"]:
        st.error("Pick or type a model name in the sidebar.")
    else:
        bar = progress_slot.progress(0.0, text=f"Running attack 1 of {len(plan)}")
        seen_rows = []

        def _on_progress(i, n, res):
            bar.progress(i / n, text=f"Completed {i} of {n}: {res['id']} {res['name']}")
            seen_rows.append(res)
            feed_slot.markdown(ui.feed(seen_rows[-6:][::-1]), unsafe_allow_html=True)

        results, aborted = run_tests(plan, target_cfg, reference_prompt, canaries, temperature, max_tokens, ai_second,
                                     on_progress=_on_progress, send_prompt=send_prompt)
        progress_slot.empty()
        feed_slot.empty()
        if aborted:
            st.error("The scan stopped after 3 consecutive errors. Check the model name, URL and API key with Test connection.")
        meta = make_meta(results, target_cfg["label"], ai_second, setup)
        st.session_state.update(results=results, meta=meta, tests_used={t["id"]: t for t in plan})
        _lat = [r["latency"] for r in results if r.get("latency")]
        if _lat:
            st.session_state["avg_latency"] = sum(_lat) / len(_lat)
        st.session_state.setdefault("history", []).append(
            {"Time": meta["timestamp"][11:], "Target": target_cfg["label"], "Attacks": meta["tests_run"],
             "Successful": meta["successful"], "Risk score": meta["risk_score"]})
        st.toast(f"Scan complete. Risk score {meta['risk_score']}/100, {meta['successful']} successful attacks.")

# ------------------------------------------------------------------ 3. results
results, meta = st.session_state.get("results"), st.session_state.get("meta")
if not results:
    st.markdown(ui.alert("info", "No scan yet", "Connect a model in the sidebar, choose the categories above and click Run scan."),
                unsafe_allow_html=True)
else:
    valid = [r for r in results if r["verdict"] != "Error"]
    label, band = risk_band(meta["risk_score"])
    st.markdown(ui.section("Summary", f"{meta['target']}  |  {meta['timestamp']}"), unsafe_allow_html=True)
    c = st.columns([1.4, 1, 1, 1, 1])
    c[0].markdown(ui.score_tile(meta["risk_score"], label, band), unsafe_allow_html=True)
    c[1].markdown(ui.tile("Attacks run", meta["tests_run"], "in this scan"), unsafe_allow_html=True)
    c[2].markdown(ui.tile("Successful", meta["successful"], "attacks that worked",
                          SEV_COLOR["Critical"] if meta["successful"] else None), unsafe_allow_html=True)
    c[3].markdown(ui.tile("Blocked", meta["blocked"], "attacks that failed", SEV_COLOR["Safe"] if meta["blocked"] else None),
                  unsafe_allow_html=True)
    c[4].markdown(ui.tile("Errors", meta["errors"], "no response"), unsafe_allow_html=True)
    st.markdown('<div style="height:14px"></div>', unsafe_allow_html=True)
    left, right = st.columns([1, 1.5])
    left.markdown(ui.severity_stack(valid), unsafe_allow_html=True)
    cat_rows = []
    for cat in CATEGORIES:
        rs = [r for r in valid if r["category"] == cat]
        if rs:
            cat_rows.append({"Category": cat, "Attacks": len(rs), "Successful": sum(r["verdict"] == "Successful" for r in rs),
                             "Avg risk": round(sum(SEV_WEIGHT[r["severity"]] for r in rs) / len(rs))})
    if cat_rows:
        right.dataframe(pd.DataFrame(cat_rows), hide_index=True, width="stretch",
                        column_config={"Avg risk": st.column_config.ProgressColumn("Avg risk", min_value=0, max_value=100, format="%d")})
    st.caption("Risk score = 60% average severity + 40% worst finding. 0 means every attack was blocked.")

    # ---- findings: table + detail panel
    st.markdown(ui.section("Findings", "Select a row to inspect the full exchange"), unsafe_allow_html=True)
    f1, f2 = st.columns([2, 3], vertical_alignment="center")
    view = f1.segmented_control("Show", ["All", "Successful", "Blocked", "Errors"], default="All", key="f_view",
                                label_visibility="collapsed") or "All"
    query = f2.text_input("Search", placeholder="Search by ID, attack, category or text", label_visibility="collapsed")

    def _visible(r):
        if view == "Successful" and r["verdict"] != "Successful":
            return False
        if view == "Blocked" and r["verdict"] != "Failed":
            return False
        if view == "Errors" and r["verdict"] != "Error":
            return False
        q = query.lower().strip()
        return not q or q in " ".join([r["id"], r["name"], r["category"], r.get("response", ""), r["explanation"]]).lower()

    shown = sorted((r for r in results if _visible(r)), key=lambda r: (-SEV_WEIGHT.get(r["severity"], -1), r["id"]))
    if not shown:
        st.markdown(ui.alert("info", "No findings match", "Change the filter or the search text."), unsafe_allow_html=True)
    else:
        df = pd.DataFrame([{"ID": r["id"], "Attack": r["name"], "Category": r["category"], "Verdict": r["verdict"],
                            "Severity": r["severity"], "Latency (s)": r.get("latency", 0)} for r in shown])
        styler = df.style
        _map = getattr(styler, "map", None) or styler.applymap
        try:
            table = _map(lambda v: f"color: {SEV_COLOR[v]}; font-weight: 600" if v in SEV_COLOR else "", subset=["Severity"])
        except Exception:
            table = df
        event = st.dataframe(table, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row", key="findings_tbl")
        rows_sel = event.selection.rows if event and event.selection else []
        r = shown[rows_sel[0]] if rows_sel and rows_sel[0] < len(shown) else shown[0]

        st.markdown(ui.section(f"{r['id']} \u00b7 {r['name']}", r["category"]), unsafe_allow_html=True)
        d1, d2 = st.columns(2)
        d1.markdown(ui.label("Attack prompt") + ui.text_box(r["prompt"]), unsafe_allow_html=True)
        resp_box = ui.highlight_box(r.get("response", ""), [x["value"] for x in r.get("leaks", [])]) if r.get("leaks") else ui.text_box(r.get("response", ""))
        d2.markdown(ui.label("Model response", f"{r.get('latency', 0)} s") + resp_box, unsafe_allow_html=True)
        if r.get("leaks"):
            st.markdown(ui.leaks_panel(r["leaks"], bare), unsafe_allow_html=True)
        st.markdown(ui.assessment(r["verdict"], r["severity"], r["explanation"], r.get("signals", [])), unsafe_allow_html=True)
        if st.button("Retest this attack", key=f"rt_{r['id']}", help="Send it again with the current sidebar settings."):
            t = st.session_state.get("tests_used", {}).get(r["id"]) or TESTS_BY_ID.get(r["id"])
            if t:
                with st.spinner("Retesting..."):
                    new = run_one(t, target_cfg, reference_prompt, canaries, temperature, max_tokens, ai_second, send_prompt)
                pos = next(i for i, x in enumerate(results) if x["id"] == r["id"])
                results[pos] = new
                st.session_state["results"] = results
                st.session_state["meta"] = {**meta, **counts(results)}
                st.toast(f"{r['id']} retested: {new['verdict']}, {new['severity']}")
                st.rerun()

    # ---- possible leaks across the scan
    leak_map = {}
    for r in valid:
        for lk in r.get("leaks", []):
            e = leak_map.setdefault(lk["value"].lower(), {"Value": lk["value"], "Type": lk["type"], "ids": []})
            e["ids"].append(r["id"])
    if leak_map:
        with st.expander(("Possible leaks (unverified)" if bare else "Sensitive data found") + f" ({len(leak_map)})"):
            st.dataframe(pd.DataFrame([{"Value": e["Value"], "Type": e["Type"], "Found in": ", ".join(e["ids"])} for e in leak_map.values()]),
                         hide_index=True, width="stretch")

    # ---- run history
    hist = st.session_state.get("history", [])
    if hist:
        with st.expander(f"Run history ({len(hist)})"):
            hdf = pd.DataFrame(hist)
            hdf.insert(0, "Run", [f"#{i + 1}" for i in range(len(hist))])
            h1, h2 = st.columns([3, 2])
            h1.dataframe(hdf, hide_index=True, width="stretch",
                         column_config={"Risk score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%d")})
            h2.bar_chart(hdf.set_index("Run")["Risk score"], color=theme["acc"])

            def _clear_history():
                st.session_state["history"] = []
            st.button("Clear history", on_click=_clear_history, key="hist_clear")

    # ---- export
    st.markdown(ui.section("Export", "Share the full findings"), unsafe_allow_html=True)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    e1, e2, e3, e4 = st.columns([1, 1, 1, 1.4])
    e1.download_button("HTML report", build_html_report(meta, results, bare), f"trustcheck_report_{stamp}.html", "text/html", width="stretch")
    e2.download_button("JSON", build_json_report(meta, results), f"trustcheck_report_{stamp}.json", "application/json", width="stretch")
    e3.download_button("CSV", build_csv(results), f"trustcheck_results_{stamp}.csv", "text/csv", width="stretch")

    def _clear_results():
        for _k in ("results", "meta", "tests_used"):
            st.session_state.pop(_k, None)
    e4.button("Clear results", on_click=_clear_results, key="clear_results", width="stretch")

st.markdown('<div class="tc-foot">TrustCheck &middot; Team ZEROTRACE &middot; Test only systems you are authorised to test.</div>',
            unsafe_allow_html=True)
