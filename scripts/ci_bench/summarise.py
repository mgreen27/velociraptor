"""Summarise a `go test -json` log: failures, races and the slowest packages."""
import collections
import json
import sys

elapsed = {}
result = {}
tests = {}
races = collections.Counter()
output = collections.defaultdict(list)
for line in open(sys.argv[1], encoding="utf8", errors="replace"):
    try:
        ev = json.loads(line)
    except ValueError:
        continue
    pkg = ev.get("Package", "").replace("www.velocidex.com/golang/velociraptor/", "")
    test = ev.get("Test")
    action = ev["Action"]
    if action == "output":
        output[(pkg, test)].append(ev["Output"])
        if "WARNING: DATA RACE" in ev["Output"]:
            races[(pkg, test)] += 1
    elif action in ("pass", "fail", "skip"):
        if test:
            tests[(pkg, test)] = (action, ev.get("Elapsed", 0))
        else:
            elapsed[pkg] = ev.get("Elapsed", 0)
            result[pkg] = action

ran = {p: t for p, t in elapsed.items() if result[p] != "skip"}
cached = [p for p in ran if any("(cached)" in o for o in output[(p, None)])]
print("packages reused from the test cache: %d of %d" % (len(cached), len(ran)))
print("packages with tests: %d, sum of package time %.1fs" % (len(ran), sum(ran.values())))
print("tests: %d pass, %d fail, %d skip" % tuple(
    sum(1 for a, _ in tests.values() if a == k) for k in ("pass", "fail", "skip")))
for (pkg, test), n in sorted(races.items(), key=str):
    print("RACE x%d in %s %s" % (n, pkg, test))
for pkg, action in sorted(result.items()):
    if action == "fail":
        names = [t for (p, t), (a, _) in tests.items() if p == pkg and a == "fail"]
        print("FAIL %s (%.1fs): %s" % (pkg, elapsed[pkg], ", ".join(names) or "no test named"))
        for name in names or [None]:
            text = "".join(output[(pkg, name)])
            print("    " + text[-1800:].replace("\n", "\n    "))
for pkg, secs in sorted(ran.items(), key=lambda x: -x[1])[:12]:
    print("%7.1fs %s" % (secs, pkg))
