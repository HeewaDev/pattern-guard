"""What the gateway refused in an open-appsec WCP run, from its decision log (aggregates only).

The decision log was written with `log.mask = true`; this script prints no log line and no
value: counts by layer and status, by the strongest WAF finding's class, indicators and
location (parameter names with digits generalised), and a few example *shapes*, where every
letter run that is not an attack keyword becomes `x` and every digit run `9`, so a shape
shows the punctuation and keywords that scored, not the recorded value. Data-only parsing.

Usage: causes.py DECISIONS_JSONL [EXAMPLES] [--json OUT]
"""
import collections
import json
import re
import sys

KEEP = set("""
select union from where and or not insert update delete drop sleep benchmark order by group
having exec execute declare cast convert char concat null like table into values case when
then else end waitfor delay count limit offset version database schema information
script javascript vbscript alert eval prompt confirm onerror onload onclick onmouseover
onfocus img src svg iframe document cookie window location function return var let const
href style data base64 http https file ftp php include require phpinfo assert system
passthru shell bash sh cmd wget curl cat etc passwd shadow echo ping whoami id ls rm chmod
tmp dev proc self environ win ini boot jndi ldap rmi class java runtime getruntime import
xml doctype entity xmlns cdata template constructor prototype proto object window top
""".split())
TOKEN = re.compile(r"[A-Za-z]+|[0-9]+|\s+|.", re.S)
DIGITS = re.compile(r"[0-9]+")


def shape(s, limit=100):
    out = []
    for tok in TOKEN.findall(s or ""):
        if tok[0].isalpha() and tok.isascii():
            out.append(tok.lower() if tok.lower() in KEEP else "x")
        elif tok[0].isdigit():
            out.append("9")
        elif tok.isspace():
            out.append(" ")
        elif tok.isascii():
            out.append(tok)
        else:
            out.append("u")  # any non-ASCII character
    text = re.sub(r"(x[ ]?){4,}", "x… ", "".join(out))
    text = re.sub(r"(.)\1{5,}", lambda m: m.group(1) * 5 + "…", text)
    return text if len(text) <= limit else text[:limit] + "…"


def where(location):
    """`query:page2` -> ('query', 'pageN'); `json.items[3].name` -> ('json', 'items[N].name')."""
    loc = location or "?"
    if loc.startswith("json") and loc[4:5] in (".", "["):  # json.a.b, json[0].query
        name = DIGITS.sub("N", loc[4:].lstrip("."))
        return "json", (name if len(name) <= 40 else name[:40] + "…")
    for sep in (":", "."):
        kind, s, name = loc.partition(sep)
        if s and kind in ("query", "body", "cookie", "header", "filename", "json", "param-name"):
            name = DIGITS.sub("N", name)
            return kind, (name if len(name) <= 40 else name[:40] + "…")
    return loc, ""


def path_shape(url):
    path = (url or "").split("?", 1)[0]
    segs = [shape(s, 24) for s in path.split("/")[1:]]
    return "/" + "/".join(segs)


def main():
    args = sys.argv[1:]
    out_json = None
    if "--json" in args:
        i = args.index("--json")
        out_json = args[i + 1]
        del args[i:i + 2]
    path = args[0]
    n_examples = int(args[1]) if len(args) > 1 else 20

    lines = refused = 0
    layer = collections.Counter()
    status = collections.Counter()
    cls = collections.Counter()
    ind = collections.Counter()
    loc_kind = collections.Counter()
    loc = collections.Counter()
    group = collections.Counter()
    examples = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except ValueError:
                continue
            lines += 1
            pg = d.get("pattern_guard") or {}
            if pg.get("action") != "block" or not pg.get("enforced"):
                continue
            refused += 1
            http = d.get("http") or {}
            layer[pg.get("layer")] += 1
            status[http.get("status")] += 1
            waf = pg.get("waf") or []
            if pg.get("layer") != "waf" or not waf:
                key = (pg.get("layer"), "-", "-", "-")
            else:
                top = max(waf, key=lambda w: w.get("score", 0))
                k, name = where(top.get("location"))
                inds = "+".join(sorted(top.get("indicators") or [])) or "-"
                cls[top.get("class")] += 1
                for i in top.get("indicators") or []:
                    ind[i] += 1
                loc_kind[k] += 1
                loc[f"{k}:{name}" if name else k] += 1
                key = (pg.get("layer"), top.get("class"), inds, k)
                if key not in examples:
                    examples[key] = {
                        "method": http.get("http_method"),
                        "path": path_shape(http.get("url")),
                        "location": f"{k}:{name}" if name else k,
                        "score": top.get("score"),
                        "sample_shape": shape(top.get("sample")),
                    }
            group[key] += 1

    def top(c, n=15):
        return [(k, v) for k, v in c.most_common(n)]

    print(f"decision-log lines {lines}; enforced blocks {refused}")
    print("  by layer:  " + ", ".join(f"{k} {v}" for k, v in top(layer)))
    print("  by status: " + ", ".join(f"{k} {v}" for k, v in top(status)))
    print("  WAF blocks by class (strongest finding): " + ", ".join(f"{k} {v}" for k, v in top(cls)))
    print("  by location kind: " + ", ".join(f"{k} {v}" for k, v in top(loc_kind)))
    print("  top indicators (strongest finding):")
    for k, v in top(ind, 15):
        print(f"    {v:>7}  {k}")
    print("  top locations:")
    for k, v in top(loc, 15):
        print(f"    {v:>7}  {k}")
    print("  top causes (layer, class, indicators, location kind):")
    for k, v in top(group, 20):
        print(f"    {v:>7}  {' | '.join(str(x) for x in k)}")
    print(f"  example shapes (one per cause, {n_examples} most frequent causes; letters -> x, digits -> 9):")
    shown = 0
    for k, _ in group.most_common():
        e = examples.get(k)
        if not e:
            continue
        print(f"    {e['method']} {e['path']}  {e['location']}  [{k[1]}: {k[2]}, {e['score']}]  {e['sample_shape']}")
        shown += 1
        if shown >= n_examples:
            break
    if out_json:
        with open(out_json, "w", encoding="utf-8") as f:
            json.dump({
                "lines": lines, "blocks": refused,
                "layer": dict(layer), "status": {str(k): v for k, v in status.items()},
                "class": dict(cls), "indicators": dict(ind.most_common(40)),
                "location_kind": dict(loc_kind), "locations": dict(loc.most_common(40)),
                "causes": [{"layer": k[0], "class": k[1], "indicators": k[2], "location": k[3],
                            "count": v, "example": examples.get(k)} for k, v in group.most_common(40)],
            }, f, indent=1)


if __name__ == "__main__":
    main()
