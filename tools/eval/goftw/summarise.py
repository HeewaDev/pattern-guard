"""Summarise a go-ftw cloud-mode run of the CRS regression tests against the gateway.

Reads go-ftw's normal output with --debug (each test's "running <id>:" line, the raw
response it received and its verdict), the CRS tests as extracted by
scripts/extract_crs_tests.py, the gateway's decision log (joined on the request id that a
block page carries) and `DUMP=1 crs_eval --pl 1` (our own harness: the WAF library's score
per test). Prints go-ftw's totals, the failures by CRS rule family, and where go-ftw and
crs_eval disagree, and why. Data-only parsing.

Usage: summarise.py FTW_LOG CRS_TESTS_JSONL DECISIONS_JSONL CRS_EVAL_DUMP OUT_JSON
"""
import collections
import json
import re
import sys

FAMILY = {
    913: "913 scanner detection",
    920: "920 protocol enforcement",
    921: "921 protocol attack",
    922: "922 multipart attack",
    930: "930 local file inclusion",
    931: "931 remote file inclusion",
    932: "932 remote code execution",
    933: "933 PHP injection",
    934: "934 generic (SSRF/SSTI/Node)",
    941: "941 XSS",
    942: "942 SQL injection",
    943: "943 session fixation",
    944: "944 Java attacks",
}
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# Each pattern starts with a literal or runs on a short slice, so a megabyte-long test
# payload on one debug line can't make the search quadratic.
RUNNING = re.compile(r"\trunning (\d+-\d+): ")
RECEIVED = re.compile(r'received data - "HTTP/\d(?:\.\d)? (\d{3})')
REQ_ID = re.compile(r'(?:request_id\\?":\\?"|<code>)([0-9a-f]+-[0-9a-f]+)')
FAILED = re.compile(r"\U0001f4a5 (\d+-\d+) failed in ")
SUMMARY = {
    "total": re.compile(r"run (\d+) total tests in "),
    "skipped": re.compile(r"skipped (\d+) tests"),
    "failed": re.compile(r" (\d+) test\(s\) failed to run"),
}


def parse_ftw(path):
    tests, order, summary = {}, [], {}
    cur = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = ANSI.sub("", raw) if "\x1b" in raw else raw
            for k, rx in SUMMARY.items():
                m = rx.search(line[:200])  # go-ftw's own lines; payload dumps are long
                if m and k not in summary:
                    summary[k] = int(m.group(1))
            m = RUNNING.match(line)
            if m:
                cur = m.group(1)
                order.append(cur)
                tests[cur] = {"result": None, "status": None, "request_id": None}
            if cur is None:
                continue
            m = RECEIVED.search(line)
            if m:
                # the last stage's answer wins
                tests[cur]["status"] = int(m.group(1))
                m = REQ_ID.search(line)
                tests[cur]["request_id"] = m.group(1) if m else None
            if len(line) < 4096:
                if "passed in " in line:
                    tests[cur]["result"] = "passed"
                elif FAILED.search(line):
                    tests[cur]["result"] = "failed"
    return tests, order, summary


def main(ftw_log, jsonl, decisions, dump, out_json):
    tests, order, summary = parse_ftw(ftw_log)
    meta = {}
    with open(jsonl, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            meta[r["id"]] = r
    decided = {}
    with open(decisions, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            pg = d.get("pattern_guard") or {}
            waf = pg.get("waf") or []
            top = max(waf, key=lambda w: w.get("score", 0)) if waf else None
            decided[pg.get("request_id")] = {
                "layer": pg.get("layer"),
                "action": pg.get("action"),
                "class": top and top.get("class"),
            }
    score = {}
    with open(dump, encoding="utf-8") as f:
        for line in f:
            p = line.split()
            if len(p) == 3 and p[0] == "dump":
                score[p[2]] = float(p[1])

    n_pass = sum(1 for t in tests.values() if t["result"] == "passed")
    n_fail = sum(1 for t in tests.values() if t["result"] == "failed")
    print("go-ftw v2.3.0, cloud mode, CRS request rules 913-944 at paranoia level 1")
    print(f"  tests in the CRS files: {summary.get('total')}, skipped (other rules): "
          f"{summary.get('skipped')}, run: {len(tests)}")
    print(f"  passed {n_pass} ({100 * n_pass / max(1, len(tests)):.1f} %), failed {n_fail} "
          f"(go-ftw's own count: {summary.get('failed')})")
    aborted = len(tests) - n_pass - n_fail
    if aborted or summary.get("total") is None:
        print(f"  INCOMPLETE: go-ftw stopped early ({aborted} test(s) without a verdict); "
              "see the end of its log")

    fam = collections.defaultdict(collections.Counter)
    why = collections.Counter()
    for tid, t in tests.items():
        m = meta.get(tid, {})
        cat = m.get("category")
        exp = m.get("expect_trigger")
        kind = {True: "attack", False: "negative", None: "status"}[exp]
        c = fam[cat]
        c[kind] += 1
        c[f"{kind}_{t['result'] or 'aborted'}"] += 1
        if t["result"] == "failed":
            st = t["status"]
            d = decided.get(t["request_id"]) or {}
            if kind == "attack":
                reason = "let through (200)" if st == 200 else f"refused with {st} ({d.get('layer', 'no log line')})"
            elif kind == "negative":
                reason = f"blocked ({st}, {d.get('layer', '?')})" if st == 403 else f"answered {st} ({d.get('layer', 'no log line')})"
            else:
                reason = f"answered {st}"
            why[(kind, reason)] += 1

    print("\nBy CRS rule family (attacks: blocked = 403; negatives: let through = 200/404/405)")
    print(f"{'family':<30} {'attacks':>8} {'passed':>7} {'failed':>7}   {'negatives':>9} {'passed':>7} {'failed':>7}   {'status-only':>11}")
    print("-" * 98)
    tot = collections.Counter()
    for cat in sorted(fam, key=lambda x: (x is None, x)):
        c = fam[cat]
        tot.update(c)
        print(f"{FAMILY.get(cat, str(cat)):<30} {c['attack']:>8} {c['attack_passed']:>7} {c['attack_failed']:>7}   "
              f"{c['negative']:>9} {c['negative_passed']:>7} {c['negative_failed']:>7}   "
              f"{c['status_passed']:>4}/{c['status']:<6}")
    print("-" * 98)
    print(f"{'all':<30} {tot['attack']:>8} {tot['attack_passed']:>7} {tot['attack_failed']:>7}   "
          f"{tot['negative']:>9} {tot['negative_passed']:>7} {tot['negative_failed']:>7}   "
          f"{tot['status_passed']:>4}/{tot['status']:<6}")

    print("\nWhy tests failed:")
    for (kind, reason), n in sorted(why.items(), key=lambda x: -x[1]):
        print(f"  {n:>5}  {kind}: {reason}")

    # agreement with our own harness (crs_eval: the WAF library alone, score >= 7 = block)
    agree = collections.Counter()
    disagree = collections.Counter()
    for tid, t in tests.items():
        m = meta.get(tid, {})
        exp = m.get("expect_trigger")
        if exp is None or tid not in score:
            continue
        ours = (score[tid] >= 7.0) == exp  # attacks blocked, negatives not
        theirs = t["result"] == "passed"
        agree[(ours, theirs)] += 1
        if ours != theirs:
            d = decided.get(t["request_id"]) or {}
            kind = "attack" if exp else "negative"
            layer = d.get("layer") or ("-" if t["status"] in (200, 404) else "no log line")
            disagree[(kind, f"crs_eval {'pass' if ours else 'fail'} (score {'>=' if score[tid] >= 7 else '<'} 7), "
                            f"gateway answered {t['status']} [{layer}]")] += 1
    print("\nAgreement with crs_eval --pl 1 (same tests, our own harness):")
    print(f"  both pass {agree[(True, True)]}, both fail {agree[(False, False)]}, "
          f"crs_eval pass / go-ftw fail {agree[(True, False)]}, crs_eval fail / go-ftw pass {agree[(False, True)]}")
    for (kind, reason), n in sorted(disagree.items(), key=lambda x: -x[1]):
        print(f"  {n:>5}  {kind}: {reason}")

    out = {
        "tool": "go-ftw v2.3.0 (cloud mode)",
        "total_tests": summary.get("total"),
        "skipped": summary.get("skipped"),
        "run": len(tests),
        "passed": n_pass,
        "failed": n_fail,
        "by_family": {str(k): dict(v) for k, v in fam.items()},
        "failure_reasons": {f"{k[0]}: {k[1]}": v for k, v in why.items()},
        "crs_eval_agreement": {f"crs_eval_{'pass' if a else 'fail'}/go-ftw_{'pass' if b else 'fail'}": v
                               for (a, b), v in agree.items()},
        "disagreements": {f"{k[0]}: {k[1]}": v for k, v in disagree.items()},
        "tests_columns": ["id", "go-ftw result", "status", "crs_eval score"],
        "tests": [[tid, tests[tid]["result"], tests[tid]["status"], score.get(tid)] for tid in order],
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(out, f, separators=(",", ":"), sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:6])
