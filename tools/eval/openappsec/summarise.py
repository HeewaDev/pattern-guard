"""The open-appsec WCP benchmark's summary, from the runs of scripts/bench_openappsec.sh.

Each run directory (runs/pl<N>-<Set>/) holds results/summary.json, written by
wcp_driver.py inside the project's container from the project's own results database, and
causes.json, written by causes.py from the gateway's decision log. The rates use the
project's definitions (report/data_loader.py): blocked = status 403 or the project's block
text; rows without an answer (status 0) are left out; false-positive rate = 100 - TNR;
balanced accuracy = (TPR + TNR) / 2.

Usage: summarise.py RUNS_DIR [--json OUT_PREFIX]   (writes OUT_PREFIX-paranoia<N>.json)
"""
import json
import os
import sys


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except OSError:
        return None


def main(runs, out_prefix=None):
    rows = {}
    for name in sorted(os.listdir(runs)):
        s = load(os.path.join(runs, name, "results", "summary.json"))
        c = load(os.path.join(runs, name, "causes.json"))
        if not s:
            continue
        pl, _, dataset = name.partition("-")
        for r in s["sets"]:
            rows[(pl, r["set"])] = (r, s, c)

    print("open-appsec WAF Comparison Project, judged by the project's own code")
    for pl in sorted({k[0] for k in rows}):
        print(f"\n[waf] paranoia = {pl[2:]}")
        rates = {}
        for dataset in ("Legitimate", "Malicious"):
            if (pl, dataset) not in rows:
                continue
            r, s, c = rows[(pl, dataset)]
            pct = 100.0 * r["blocked"] / r["answered"] if r["answered"] else 0.0
            rates[dataset] = pct
            fast = " (project's --fast sample: 15 % of each file, seed 42)" if s.get("fast_mode") else ""
            print(f"  {dataset}{fast}: {r['sent']} sent, {r['answered']} answered, "
                  f"{r['blocked']} blocked = {pct:.3f} %")
            print(f"    no answer (status 0, left out): {r['no_answer']}; "
                  f"refused with a status other than 403 (counted as passed by the project): "
                  f"{r['refused_not_blocked']}")
            others = [x for x in s["status"] if x["set"] == dataset and x["status"] not in (200, 403)]
            if others:
                print("    other statuses: " + ", ".join(f"{x['status']}: {x['n']}" for x in others))
            if c:
                print(f"    gateway decision log: {c['blocks']} enforced blocks "
                      f"({', '.join(f'{k} {v}' for k, v in sorted(c['layer'].items(), key=lambda x: -x[1]))})")
            if dataset == "Legitimate":
                cats = [x for x in s["category"] if x["set"] == dataset]
                worst = sorted(cats, key=lambda x: -x["blocked"] / max(1, x["answered"]))
                print("    by the project's site category (blocked / answered):")
                for x in worst:
                    print(f"      {str(x['category']):<18} {x['blocked']:>6} / {x['answered']:<7} "
                          f"{100.0 * x['blocked'] / max(1, x['answered']):6.2f} %")
                tests = [x for x in s["tests_with_blocks"] if x["set"] == dataset]
                print(f"    recorded sessions (files) with at least one block: {len(tests)}")
            else:
                cats = [x for x in s["category"] if x["set"] == dataset]
                print("    by attack category (blocked / answered): " + ", ".join(
                    f"{x['category']} {x['blocked']}/{x['answered']}" for x in cats))
        if len(rates) == 2:
            tnr = 100.0 - rates["Legitimate"]
            tpr = rates["Malicious"]
            print(f"  TPR {tpr:.3f}  TNR {tnr:.3f}  FPR {rates['Legitimate']:.3f}  "
                  f"balanced accuracy {(tpr + tnr) / 2:.3f}")
        if out_prefix:
            doc = {"paranoia": int(pl[2:]), "rates_pct": rates}
            for dataset in ("Legitimate", "Malicious"):
                if (pl, dataset) in rows:
                    r, s, c = rows[(pl, dataset)]
                    doc[dataset] = {"project_counts": s, "gateway_decision_log": c}
            with open(f"{out_prefix}-paranoia{pl[2:]}.json", "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=1, sort_keys=True)
                f.write("\n")


if __name__ == "__main__":
    args = sys.argv[1:]
    prefix = args[args.index("--json") + 1] if "--json" in args else None
    main(args[0], prefix)
