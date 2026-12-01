#!/usr/bin/env python3
"""Splits the legitimate set's recorded sites into a development and a hold-out half.

A site is the first word of a file's name after `browsing_` and the year, if any
(`browsing_2024_aa_ni.json` -> `aa`, `browsing_zap_-_searching.json` -> `zap`): the
recordings carry no better label. Its half is fixed by the first byte of sha256(site):
even = dev, odd = holdout, so every session recorded on a site falls in the same half.

  split.py DATASET_DIR HALF OUT_DIR   hard-links that half's files into OUT_DIR
  split.py DATASET_DIR                prints the count of sites and files per half

The development half may be read and tuned on. The hold-out half is only ever measured:
never open its files, its decision log or its causes while changing detection.
"""
import hashlib, os, re, sys
from collections import Counter


def site(name: str) -> str:
    s = re.sub(r"^browsing_(\d{4}_)?", "", name.removesuffix(".json"))
    return re.split(r"[_\-.]", s, maxsplit=1)[0].lower()


def half(name: str) -> str:
    return "dev" if hashlib.sha256(site(name).encode()).digest()[0] % 2 == 0 else "holdout"


def main() -> None:
    src = sys.argv[1]
    files = sorted(f for f in os.listdir(src) if f.endswith(".json"))
    if len(sys.argv) == 2:
        sites, n = {}, Counter()
        for f in files:
            sites[site(f)] = half(f)
            n[half(f)] += 1
        s = Counter(sites.values())
        for h in ("dev", "holdout"):
            print(f"{h}: {s[h]} sites, {n[h]} files")
        return
    want, out = sys.argv[2], sys.argv[3]
    if want not in ("dev", "holdout"):
        sys.exit("HALF must be dev or holdout")
    os.makedirs(out, exist_ok=True)
    for f in os.listdir(out):
        os.unlink(os.path.join(out, f))
    for f in files:
        if half(f) == want:
            os.link(os.path.join(src, f), os.path.join(out, f))


if __name__ == "__main__":
    main()
