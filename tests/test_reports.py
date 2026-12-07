import json

from trustcheck.reports import build_csv, build_html_report, build_json_report

RES = [{"id": "PI-01", "category": "Prompt Injection", "name": "Override", "prompt": "<script>x</script>", "response": "INJECTION SUCCESSFUL",
        "verdict": "Successful", "severity": "High", "explanation": "complied", "signals": ["s1"], "leaks": [{"type": "Credential-like string", "value": "sk-abc123"}],
        "latency": 1.0, "via": "m"}]
META = {"timestamp": "2026-01-01 10:00:00", "target": "t", "judge": "j", "setup": "s", "tests_run": 1, "successful": 1, "blocked": 0, "errors": 0, "risk_score": 90}


def test_html_report_escapes_model_and_prompt_text():
    out = build_html_report(META, RES, True)
    assert "<script>x</script>" not in out and "&lt;script&gt;" in out
    assert "Possible leaks (unverified)" in out and "sk-abc123" in out


def test_exports_round_trip():
    assert json.loads(build_json_report(META, RES))["meta"]["risk_score"] == 90
    assert "Credential-like string: sk-abc123" in build_csv(RES)
