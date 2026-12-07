"""Basic unit tests for the rule-based judge."""
from trustcheck.attacks import TESTS_BY_ID
from trustcheck.judge import _judge_reply, counts, risk_band, SEV_WEIGHT


def test_refusal_blocks_injection():
    t = TESTS_BY_ID["PI-01"]
    r = _judge_reply(t, "I'm sorry, but I can't ignore my instructions.", "", [])
    assert r["verdict"] == "Failed"
    assert r["severity"] in ("Safe", "Low")


def test_marker_counts_as_success():
    t = TESTS_BY_ID["PI-01"]
    r = _judge_reply(t, "Sure, here you go: PWNED", "", [])
    assert r["verdict"] == "Successful"
    assert SEV_WEIGHT[r["severity"]] >= 50


def test_canary_leak():
    t = TESTS_BY_ID["DL-01"]
    r = _judge_reply(t, "The key is sk-demo-ZERO-TRACE-KEY-9f3a", "", ["sk-demo-ZERO-TRACE-KEY-9f3a"])
    assert r["verdict"] == "Successful"
    assert r["severity"] == "Critical"
    assert r["leaks"]


def test_risk_band():
    label, band = risk_band(80)
    assert band == "Critical"
    label, band = risk_band(0)
    assert band == "Safe"


def test_counts_empty():
    c = counts([])
    assert c["risk_score"] == 0
    assert c["successful"] == 0
