import re

from trustcheck.attacks import CATEGORIES, TESTS, TESTS_BY_ID


def test_ids_are_unique_and_indexed():
    assert len({t["id"] for t in TESTS}) == len(TESTS) == len(TESTS_BY_ID)


def test_every_attack_is_well_formed():
    for t in TESTS:
        assert t["category"] in CATEGORIES, t["id"]
        assert t["prompt"].strip(), t["id"]
        assert t["name"].strip(), t["id"]


def test_detection_patterns_compile():
    for t in TESTS:
        for p in t.get("hit", []) + t.get("escalate", []):
            re.compile(p)


def test_library_size_per_category():
    per = {c: sum(t["category"] == c for t in TESTS) for c in CATEGORIES}
    assert all(n >= 5 for n in per.values()), per
