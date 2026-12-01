"""Prepare a go-ftw cloud-mode run of the OWASP CRS regression tests (data-only parsing).

go-ftw's cloud mode (v2.3.0, runner/check_status.go) judges a stage by its HTTP status only
when the stage declares an expected `status`; a stage without one passes whatever the WAF
answered. Almost every CRS test asserts rule ids in the log instead (`expect_ids`,
`no_expect_ids`) and declares no status, so plain `--cloud` would pass them unchecked.

This writes a go-ftw platform-overrides file (the mechanism the CRS project itself uses
for nginx and Coraza) that gives each stage *without* a status the status cloud mode
expects, keeping the stage's log assertions:

  * expect_ids / match_regex (a rule must fire)      -> status 403 (blocked)
  * no_expect_ids / no_match_regex (must stay silent) -> status 200 (go-ftw then accepts
    200, 404 or 405)

go-ftw still does the judging (assertCloudStatus). Stages that already declare a status are
left as they are. It also writes the --include regular expression that selects the same
tests `crs_eval --pl 1` scores: rules of the request categories 913-944 whose paranoia level
is 1 (or not set), taken from crs_tests.jsonl (scripts/extract_crs_tests.py).

Usage: cloud_overrides.py CRS_DIR CRS_TESTS_JSONL OUT_OVERRIDES_YAML OUT_INCLUDE_TXT
"""
import glob
import json
import os
import sys

import yaml


def stage_list(test):
    out = []
    for st in test.get("stages") or []:
        out.append(st.get("stage", st))  # tolerate the old nesting
    return out


def cloud_status(output):
    log = output.get("log") or {}
    if log.get("expect_ids") or log.get("match_regex") or output.get("log_contains"):
        return 403
    if log.get("no_expect_ids") or log.get("no_match_regex") or output.get("no_log_contains"):
        return 200
    return None


def main(crs, jsonl, out_overrides, out_include):
    tdir = os.path.join(crs, "tests", "regression", "tests")
    overrides = []
    stages = with_status = given = 0
    for path in sorted(glob.glob(os.path.join(tdir, "**", "*.yaml"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        if not isinstance(doc, dict) or "tests" not in doc:
            continue
        rule = int(doc["rule_id"])
        for t in doc["tests"]:
            for i, st in enumerate(stage_list(t)):
                stages += 1
                output = dict(st.get("output") or {})
                if output.get("status") is not None:
                    with_status += 1
                    continue
                status = cloud_status(output)
                if status is None:
                    continue
                output["status"] = status
                given += 1
                overrides.append({
                    "rule_id": rule,
                    "test_ids": [int(t["test_id"])],
                    "stage_ids": [i],
                    "reason": "cloud mode: judge the log assertion by the status",
                    "output": output,
                })
    doc = {
        "version": "v0.0.0",
        "meta": {
            "engine": "pattern-guard",
            "platform": "pattern-guard-gateway",
            "annotations": [{"purpose": "go-ftw cloud mode: a status for every stage"}],
        },
        "test_overrides": overrides,
    }
    with open(out_overrides, "w", encoding="utf-8") as f:
        yaml.safe_dump(doc, f, sort_keys=False, allow_unicode=True, width=1 << 20)

    rules = set()
    with open(jsonl, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            cat = r.get("category")
            if cat is None or not 913 <= cat <= 944:
                continue
            if (r.get("rule_pl") or 1) <= 1:
                rules.add(r["rule_id"])
    with open(out_include, "w", encoding="utf-8") as f:
        f.write("^(?:" + "|".join(str(r) for r in sorted(rules)) + ")-\n")
    print(f"stages {stages}: {with_status} declare a status, {given} given one for cloud mode; "
          f"{len(rules)} PL1 rules in categories 913-944 included")


if __name__ == "__main__":
    main(*sys.argv[1:5])
