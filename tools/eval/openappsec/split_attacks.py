#!/usr/bin/env python3
"""Splits the attack set's requests into a development and a hold-out half.

The legitimate set is split by site (split.py); the attack set has no sites, so each
request is placed by itself: the first byte of sha256 over the request (its method, url,
headers and data, as canonical JSON) decides, even = dev, odd = holdout. A request that
appears twice falls in the same half both times, so no request is in both halves.

  split_attacks.py MALICIOUS_DIR OUT_ROOT   writes OUT_ROOT/datasets-dev/Malicious/<file> and
                                            OUT_ROOT/datasets-holdout/Malicious/<file>, and
                                            prints the count of requests per file and half

The development half may be read and tuned on. The hold-out half is only ever measured
(totals): never open its files, its decision log or its causes while changing detection.
Decided by the owner on 2026-12-09, when 95 % of the misses left were path traversal and
the development lists no longer showed that gap.
"""
import hashlib, json, os, sys


def half(request: dict) -> str:
    key = json.dumps(request, sort_keys=True, ensure_ascii=True).encode()
    return "dev" if hashlib.sha256(key).digest()[0] % 2 == 0 else "holdout"


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, root = sys.argv[1], sys.argv[2]
    outs = {h: os.path.join(root, f"datasets-{h}", "Malicious") for h in ("dev", "holdout")}
    for out in outs.values():
        os.makedirs(out, exist_ok=True)
    for name in sorted(f for f in os.listdir(src) if f.endswith(".json")):
        with open(os.path.join(src, name), encoding="utf-8") as f:
            requests = json.load(f)
        parts = {"dev": [], "holdout": []}
        for r in requests:
            parts[half(r)].append(r)
        for h, rows in parts.items():
            with open(os.path.join(outs[h], name), "w", encoding="utf-8") as f:
                json.dump(rows, f, ensure_ascii=True)
        print(f"{name}: dev {len(parts['dev'])}, holdout {len(parts['holdout'])}")


if __name__ == "__main__":
    main()
