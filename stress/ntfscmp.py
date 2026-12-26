# Scans copies of real files through the file API and through raw NTFS, and compares the hits
import collections, json, os, subprocess, sys, time

W = r"C:\cmp"
OUT = r"X:\output"
LOG = []


def say(*a):
    print(*a, flush=True)


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, errors="replace", **k)


def pick(lo, hi, want):
    src = []
    for top in (r"C:\Windows\System32", r"C:\Program Files\Git", r"C:\Windows\INF", r"C:\Program Files\dotnet",
                r"C:\Program Files\PowerShell", r"C:\Windows\Fonts"):
        for root, dirs, names in os.walk(top):
            for n in names:
                p = os.path.join(root, n)
                try:
                    if os.path.islink(p):
                        continue
                    s = os.path.getsize(p)
                except OSError:
                    continue
                if lo <= s < hi:
                    src.append(p)
    src.sort()
    return src[::max(1, len(src) // want)][:want]


def copy(src, folder):
    done = []
    for i, p in enumerate(src):
        d = os.path.join(folder, "f%04d.bin" % i)
        try:
            data = open(p, "rb").read()
            with open(d, "wb") as f:
                f.write(data)
        except OSError:
            continue
        done.append(dict(I="f%04d" % i, P=d, S=p, Size=len(data)))
    return done


# Zero filled 64 KB units: compressed files have no clusters for these
def holes(path):
    data = open(path, "rb").read()
    z = [not any(data[i:i + 65536]) for i in range(0, len(data), 65536)]
    used = [i for i, x in enumerate(z) if not x]
    if not used:
        return 0, 0
    return sum(z[used[0]:used[-1]]), sum(z[used[-1]:]) + sum(z[:used[0]])


def extents(path):
    r = sh("fsutil", "file", "queryextents", path)
    return sum("LCN" in l and "0xffffffffffffffff" not in l.lower() for l in r.stdout.splitlines())


RULES = r'''
import "pe"
rule MZ { strings: $mz = "This program cannot be run in DOS mode" condition: uint16(0) == 0x5a4d and $mz }
rule MZVersion { strings: $a = "VS_VERSION_INFO" wide condition: uint16(0) == 0x5a4d and $a }
rule MZMicrosoft { strings: $a = "Microsoft Corporation" wide $b = ".text" $c = "KERNEL32.dll" nocase condition: uint16(0) == 0x5a4d and 2 of them }
rule PeSections { condition: pe.is_pe and pe.number_of_sections > 3 }
rule Both { strings: $a = "error" $b = "warning" condition: all of them }
rule NotBoth { strings: $a = "error" $b = "warning" condition: $a and not $b }
rule Url { strings: $u = /https?:\/\/[a-z0-9.\-]{4,40}\/[a-z]{3,10}/ condition: $u }
rule Mid { condition: filesize > 100KB and filesize < 900KB }
rule AtEnd { strings: $a = /[a-zA-Z0-9_]{6}/ condition: $a in (filesize - 64 .. filesize) }
'''
Q = '''
LET Rules <= RULES
LET Files = SELECT * FROM parse_json_array(data=read_file(filename=List, length=100000000))
SELECT * FROM foreach(row=Files, workers=4, query={
  SELECT I, Rule, String.Name AS N, String.Offset AS O, format(format="%x", args=str(str=String.Data)) AS D
  FROM PLUGIN(rules=Rules, number=100000, context=8, files=P, accessor="ACC", blocksize=10000000) })'''


def run(exe, plugin, acc, listfile):
    s = time.time()
    p = plugin
    q = Q.replace("RULES", "'''" + RULES + "'''", 1).replace("ACC", acc)
    if plugin == "yarax":
        q = q.replace("PLUGIN(", "yarax(dll_path=\"x=>'C:/cmp/yara_x_capi.dll'\", ")
    else:
        q = q.replace("PLUGIN(", "yara(")
    r = sh(os.path.join(OUT, exe), "query", q, "--env", "List=" + listfile, "--format", "jsonl", timeout=900)
    d = collections.defaultdict(list)
    rows = 0
    for l in r.stdout.splitlines():
        if l.startswith("{"):
            x = json.loads(l)
            rows += 1
            d[x["I"]].append((x["Rule"], x["N"], x["O"], x["D"]))
    if r.returncode or not rows:
        say("exit", r.returncode, r.stderr[-1500:])
    return {k: sorted(v, key=str) for k, v in d.items()}, rows, time.time() - s


def compare(name, files, listfile):
    json.dump(files, open(listfile, "w"))
    h = {f["I"]: holes(f["P"]) for f in files}
    e = {f["I"]: extents(f["P"]) for f in files}
    names = {f["I"]: f["S"] for f in files}
    say("== %s: %d files, %d MB, in more than one extent: %d, zero units between data: %d, only at an end: %d" % (
        name, len(files), sum(f["Size"] for f in files) >> 20, sum(v > 1 for v in e.values()),
        sum(v[0] > 0 for v in h.values()), sum(v[0] == 0 and v[1] > 0 for v in h.values())))
    for plugin in ("yara", "yarax"):
        base, rows, t = run("new.exe", plugin, "file", listfile)
        say("%-5s file API          rows %7d files with hits %d %.1fs" % (plugin, rows, len(base), t))
        for exe in ("master.exe", "new.exe"):
            d, rows, t = run(exe, plugin, "ntfs", listfile)
            diff = [f for f in names if d.get(f, []) != base.get(f, [])]
            lost = collections.Counter(r for f in names for r in {x[0] for x in base.get(f, [])} - {x[0] for x in d.get(f, [])})
            extra = collections.Counter(r for f in names for r in {x[0] for x in d.get(f, [])} - {x[0] for x in base.get(f, [])})
            say("%-5s ntfs, %-10s   rows %7d files that differ: %d (with zero units: %d) rules lost %s extra %s %.1fs" % (
                plugin, exe, rows, len(diff), sum(sum(h[f]) > 0 for f in diff), dict(lost), dict(extra), t))
            if exe == "new.exe":
                for f in diff[:12]:
                    b, n = base.get(f, []), d.get(f, [])
                    say("   ", names[f], "holes", h[f], "extents", e[f], "hits", len(b), len(n),
                        [x[:3] for x in b if x not in n][:2], [x[:3] for x in n if x not in b][:2])


os.makedirs(W + r"\c", exist_ok=True)
sh("compact", "/c", "/q", W + r"\c")
files = copy(pick(70000, 9000000, 1200) + pick(1, 70000, 150), W + r"\c")
r = sh("compact", "/q", W + r"\c")
say(r.stdout.strip()[-300:])

# A volume where the free space is in small pieces
open(W + r"\dp.txt", "w").write(r"""create vdisk file=C:\cmp\v.vhd maximum=1200 type=expandable
select vdisk file=C:\cmp\v.vhd
attach vdisk
create partition primary
format fs=ntfs quick label=TEST
assign letter=V
""")
say(sh("diskpart", "/s", W + r"\dp.txt").stdout.strip()[-200:])
os.makedirs(r"V:\fill")
n = 0
try:
    while True:
        with open(r"V:\fill\%d" % n, "wb") as f:
            f.write(b"x" * 65536)
        n += 1
except OSError:
    pass
for i in range(0, n, 2):
    try:
        os.unlink(r"V:\fill\%d" % i)
    except OSError:
        pass
frag = copy(pick(70000, 4000000, 300), "V:\\")
sh("powershell", "-c", "Write-VolumeCache C; Write-VolumeCache V")
time.sleep(5)
compare("compressed", files, W + r"\c.json")
compare("fragmented", frag, W + r"\v.json")

# Locked files: without an accessor yara() falls back to raw NTFS
say("== locked files, number of scans without an accessor")
for f in (r"C:\Windows\System32\config\SYSTEM", r"C:\Windows\System32\config\SOFTWARE", r"C:\Windows\System32\config\SAM",
          r"C:\Windows\System32\config\DRIVERS", r"C:\Windows\System32\config\COMPONENTS"):
    res = []
    for exe in ("master.exe", "new.exe"):
        for acc in ("", ", accessor='ntfs'"):
            r = sh(os.path.join(OUT, exe), "query",
                   "SELECT count() AS Scans, FileName FROM yara(rules='rule Any { condition: true }', number=1000000, files=F" + acc + ") GROUP BY 1",
                   "--env", "F=" + f, "--format", "jsonl", timeout=300)
            res.append("%s%s: %s" % (exe, acc, [json.loads(l)["Scans"] for l in r.stdout.splitlines() if l.startswith("{")] or r.stderr[-200:]))
    try:
        size = os.path.getsize(f)
    except OSError as x:
        size = x
    say(f, size, res)
