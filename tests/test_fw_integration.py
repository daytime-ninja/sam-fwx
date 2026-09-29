"""Integration checks against a real firmware extraction.

Set EXYNOS_FW_OUT to an extraction directory (<out>/<build>) produced by
``python -m exynos_fw extract``; the tests are skipped otherwise.
"""
import hashlib
import json
import os

import pytest

OUT = os.environ.get("EXYNOS_FW_OUT")
pytestmark = pytest.mark.skipif(not OUT or not os.path.exists(os.path.join(OUT or "", "report.json")),
                                reason="EXYNOS_FW_OUT not set to an extraction")


def _report():
    with open(os.path.join(OUT, "report.json"), encoding="utf-8") as f:
        return json.load(f)


def _manifest():
    with open(os.path.join(OUT, "manifest.jsonl"), encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def test_report_clean():
    r = _report()
    assert r["ok"], (r["errors"], r["validation"]["invalid_files"][:5])
    stage = r["stages"].get("super") or r["stages"]["images"]   # dynamic vs standalone partitions
    assert stage["verify"] and all(v["ok"] for v in stage["verify"].values() if v["ok"] is not None)


def test_trustlets_all_verified():
    s = _report()["stages"]["trustlets"]
    sec = s["by_format"].get("SEC2", 0) + s["by_format"].get("SEC3", 0)
    assert sec and s["signature_verified"] == sec and s["chain_verified"] == sec
    assert not s["invalid"]


def test_sepolicy_crosschecks():
    s = _report()["stages"]["sepolicy"]
    errs = [c for c in s["checks"] if c.get("severity", "error") == "error"]
    assert errs and all(c["ok"] for c in errs)
    assert s["precompiled_complete"]


def test_teegris_stage():
    t = _report()["stages"]["tzar"]
    assert t["ok"] and t["files"] and t["root_certificates"] >= 1
    # policydb.bin exists from the Exynos 1380 generation on; when present it must fully parse
    assert t["policy_complete"] or not t["policy_present"]
    if t.get("container_verified_by"):
        assert t["container_verified_by"]["ok"]


def test_files_match_manifest_hashes():
    for rec in _manifest():
        if rec["kind"] == "symlink":
            continue
        with open(os.path.join(OUT, *rec["path"].split("/")), "rb") as f:
            assert hashlib.sha256(f.read()).hexdigest() == rec["sha256"], rec["path"]
