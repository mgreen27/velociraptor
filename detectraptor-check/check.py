"""Run two versions of a DetectRaptor artifact on this Windows machine and compare the rows."""
import collections, ctypes, datetime, json, os, re, subprocess, sys, time
from ctypes import wintypes

EXE = os.path.abspath(r"output\velociraptor.exe")
DEFS = os.path.abspath(r"detectraptor-check\defs")
OUT = r"D:\check"
os.makedirs(OUT, exist_ok=True)


def collect(version, artifact, timeout=1200, **args):
    command = [EXE, "-v", "--definitions", os.path.join(DEFS, version), "artifacts", "collect",
               "DetectRaptor.Windows.Detection." + artifact, "--format=jsonl"]
    for name, value in args.items():
        command += ["--args", f"{name}={value}"]
    path = os.path.join(OUT, f"{artifact}-{version}-{time.time_ns()}")
    start, note = time.time(), ""
    with open(path, "wb") as out, open(path + ".log", "wb") as log:
        process = subprocess.Popen(command, stdout=out, stderr=log)
        try:
            process.wait(timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            note = " TIMEOUT"
    wall = time.time() - start
    times = [wintypes.FILETIME() for _ in range(4)]
    ctypes.windll.kernel32.GetProcessTimes(wintypes.HANDLE(int(process._handle)), *map(ctypes.byref, times))
    cpu = sum((t.dwHighDateTime << 32 | t.dwLowDateTime) / 1e7 for t in times[2:])
    with open(path, encoding="utf-8", errors="replace") as stream:
        rows = [json.loads(line) for line in stream if line.startswith("{")]
    with open(path + ".log", encoding="utf-8", errors="replace") as stream:
        log = stream.read().splitlines()
    print(f"{artifact:13} {version:8} {json.dumps(args):60} wall {wall:7.1f} s  cpu {cpu:7.1f} s  "
          f"rows {len(rows):6}  exit {process.returncode}{note}", flush=True)
    problems = collections.Counter(re.sub(r"^\[(\w+)\] \S+", r"\1", line)[:230] for line in log
                                   if re.search(r"\[ERROR\]|ERROR:|PermissionDenied|Symbol .* not found|PANIC", line))
    for line, count in problems.most_common(6):
        print(f"    log {count}x {line}")
    for line in log:
        if "vss: Found" in line:
            print("   ", line[:160])
    return rows


def compare(title, old, new, key, show=25):
    a, b = (collections.Counter(map(key, rows)) for rows in (old, new))
    gone, added = a - b, b - a
    print(f"  {title}: {sum(a.values())} and {sum(b.values())} rows, only old {sum(gone.values())}, only new {sum(added.values())}")
    for mark, rest in (("-", gone), ("+", added)):
        for item in sorted(rest)[:show]:
            print(f"    {mark} {str(item)[:400]}")
    print(flush=True)


def whole(row):
    return json.dumps(row, sort_keys=True)


def by_rule(rows, name, samples=3):
    found = collections.defaultdict(list)
    for row in rows:
        found[name(row)].append(row)
    for rule in sorted(found):
        paths = sorted({row.get("OSPath") or row.get("EntryPath") or "" for row in found[rule]})
        print(f"    {rule} {len(found[rule])}x  " + " | ".join(p[:140] for p in paths[:samples]))


def evtx():
    # Events reach the files with a delay. Only compare those from before the first run.
    until = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    time.sleep(45)
    logs = r"C:\Windows\System32\winevt\Logs"
    sizes = {name: os.path.getsize(os.path.join(logs, name)) for name in os.listdir(logs)}
    for name, size in sorted(sizes.items(), key=lambda item: -item[1])[:12]:
        print(f"    {size / 2**20:7.1f} MB {name}")
    def key(row):
        rule = row["Detection"]
        return json.dumps([rule["ID"], row["Channel"], row["EventID"], rule["HitString"], row["EventTime"], row["OSPath"],
                           row["EventData"], row["Message"]], sort_keys=True)
    for age in ("0", "1"):
        args = dict(DateBefore=until, VSSAnalysisAge=age)
        old = collect("fixes", "Evtx", **args)
        new = collect("speed", "Evtx", **args)
        compare("old and new", old, new, key)
        by_rule(new, lambda row: row["Detection"]["ID"])
        print("    logs:", collections.Counter(row["OSPath"] for row in new))
    for name in ("Security", "Microsoft-Windows-PowerShell%4Operational", "Windows PowerShell", "PowerShellCore%4Operational"):
        print("   ", name, subprocess.run([EXE, "query", "--format=jsonl", "SELECT System.EventID.Value AS ID, count() AS N, "
              "sum(item=len(list=format(format='%v %v', args=[EventData, Message]))) AS Chars FROM parse_evtx("
              f"filename='C:/Windows/System32/winevt/Logs/{name}.evtx') GROUP BY ID ORDER BY N DESC LIMIT 12"],
              capture_output=True, text=True, encoding="utf-8").stdout.replace("\n", " "))
    print(flush=True)


def defender():
    rows = collect("coverage", "Evtx", DetectionRegex="defen")
    for row in rows[:8]:
        print("   ", json.dumps(row)[:2500])
    speed = collect("speed", "Evtx", DetectionRegex=".")
    coverage = collect("coverage", "Evtx")
    print("    rules:", collections.Counter(row["Detection"]["ID"] for row in speed),
          collections.Counter(row["Detection"]["ID"] for row in coverage))


def amcache():
    master = collect("master", "Amcache")
    names = collect("pr109", "Amcache")
    compare("master and PR 109", master, names, lambda r: (r["RuleID"], r["OSPath"]))
    fixes = collect("fixes", "Amcache")
    speed = collect("speed", "Amcache")
    compare("before and after the grouping", fixes, speed, whole)
    by_rule(speed, lambda row: row["RuleID"])
    for level in ("High", "Critical"):
        collect("speed", "Amcache", CriticalityLevel=level)


def rename():
    glob = r"C:/{Program Files,Program Files (x86),ProgramData,Windows/System32,msys64}/**/*.exe"
    master = collect("master", "BinaryRename", TargetGlob=glob)
    fixes = collect("fixes", "BinaryRename", TargetGlob=glob)
    compare("master and fixes", master, fixes, lambda r: (
        r["OSPath"], (r.get("VersionInformation") or {}).get("OriginalFilename"),
        (r.get("VersionInformation") or {}).get("InternalName")), show=60)


def hijack():
    rows = collect("fixes", "HijackLibsMFT", timeout=1500)
    empty = [row for row in rows if not all((row["SITimestamps"] or {}).values()) or not all((row["FNTimestamps"] or {}).values())]
    print(f"    rows without one of the eight timestamps: {len(empty)}")
    for row in rows[:3]:
        print("   ", json.dumps({k: row[k] for k in ("OSPath", "SITimestamps", "FNTimestamps")})[:700])
    print(flush=True)


def mft():
    key = lambda r: (r["RuleID"], r["OSPath"])
    grouped = collect("grouped", "MFT")
    names = collect("pr109", "MFT")
    compare("before and after the looser names", grouped, names, key, show=120)
    by_rule(names, lambda row: row["RuleID"], samples=2)
    master = collect("master", "MFT", timeout=2400)
    compare("master and the faster filter", master, grouped, key, show=60)


for suite in sys.argv[1:]:
    print(f"== {suite}", flush=True)
    globals()[suite]()
