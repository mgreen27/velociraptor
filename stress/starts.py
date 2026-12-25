import collections, json, sys
rows = []
for l in open(sys.argv[1], encoding="utf-8", errors="replace"):
    l = l.strip()
    if l.startswith("{"):
        rows.append(json.loads(l))
c = collections.Counter(); before = collections.Counter(); prev = None; examples = []
for r in rows:
    readable = len(r["Protection"] or "") > 1 and r["Protection"][1] == "r"
    if readable:
        odd = "odd" if (r["Address"] // 4096) % 2 else "even"
        ok = "right" if r["Parsed"] == r["Expected"] else "WRONG"
        c[(odd, ok)] += 1
        if ok == "WRONG":
            adjacent = prev and prev["Address"] + prev["Size"] == r["Address"]
            before[(prev["State"], prev["Protection"]) if adjacent else "gap"] += 1
            if len(examples) < 4:
                examples.append((hex(r["Address"]), r["MappingName"][-40:], r["Protection"], r["Parsed"], r["Expected"]))
    prev = r
print("  region starts:", ", ".join(f"{a} page {b} {n}" for (a, b), n in sorted(c.items())))
print("  region before the wrong ones:", dict((str(k), v) for k, v in before.items()))
print("  examples:", examples)
