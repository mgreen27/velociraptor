# Is the content of NTFS compressed files right through raw NTFS, with the current go-ntfs and with the fix
import glob, hashlib, json, os, random, subprocess, sys, time

sys.argv = ["x"]
src = open(r"X:\stress\ntfscmp.py").read()
exec(src[:src.index("os.makedirs(W + r\"\\c\", exist_ok=True)")])
md5 = lambda d: hashlib.md5(d).hexdigest()
os.makedirs(W, exist_ok=True)
EXES = tuple(os.environ.get("EXES", "new.exe fixed.exe").split())


def diskpart(text):
    open(W + r"\dp.txt", "w").write(text)
    say(sh("diskpart", "/s", W + r"\dp.txt").stdout.strip()[-60:])


def volume(name, mb, letter):
    diskpart(r"""create vdisk file=C:\cmp\%s.vhd maximum=%d type=expandable
select vdisk file=C:\cmp\%s.vhd
attach vdisk
create partition primary
format fs=ntfs quick label=TEST
assign letter=%s
""" % (name, mb, name, letter))


def flush(*letters):
    sh("powershell", "-c", "; ".join("Write-VolumeCache " + l for l in letters))
    time.sleep(5)


def query(exe, q, *env):
    e = []
    for x in env:
        e += ["--env", x]
    r = sh(os.path.join(OUT, exe), "query", q, *e, "--format", "jsonl", timeout=900)
    rows = [json.loads(l) for l in r.stdout.splitlines() if l.startswith("{")]
    return rows, r.stderr


def hashes(exe, files):
    json.dump(files, open(W + r"\h.json", "w"))
    rows, err = query(exe, '''
LET Files = SELECT * FROM parse_json_array(data=read_file(filename=List, length=100000000))
SELECT I, hash(path=P, accessor="ntfs").MD5 AS H FROM Files''', "List=" + W + r"\h.json")
    if len(rows) != len(files):
        say("rows", len(rows), err[-800:])
    return {x["I"]: x["H"] for x in rows}


# How the 16 cluster units of a file are stored
def units(path):
    kinds = {"split": 0, "zero after compressed": 0, "zero": 0}
    ext = []
    for l in sh("fsutil", "file", "queryextents", path).stdout.splitlines():
        w = l.split()
        if "LCN:" in w:
            ext.append((int(w[w.index("VCN:") + 1], 16), int(w[w.index("Clusters:") + 1], 16), int(w[w.index("LCN:") + 1], 16)))
    unit = {}
    for v, c, l in ext:
        hole = l == 0xffffffffffffffff
        while c > 0:
            n = min(c, 16 - v % 16)
            unit.setdefault(v // 16, []).append((n, hole))
            v += n
            c -= n
    last = None
    for u in sorted(unit):
        p = unit[u]
        if all(h for n, h in p):
            kinds["zero"] += 1
            if last == "compressed":
                kinds["zero after compressed"] += 1
            last = "zero"
        elif any(h for n, h in p):
            last = "compressed"
        else:
            last = "plain"
            if len(p) > 1:
                kinds["split"] += 1
    return kinds


def check(name, files):
    want = {f["I"]: md5(open(f["P"], "rb").read()) for f in files}
    kind = {f["I"]: units(f["P"]) for f in files}
    say("== %s: %d files, %d MB. With a zero unit after a compressed one: %d, with a split plain unit: %d" % (
        name, len(files), sum(f["Size"] for f in files) >> 20,
        sum(k["zero after compressed"] > 0 for k in kind.values()), sum(k["split"] > 0 for k in kind.values())))
    for exe in EXES:
        t = time.time()
        h = hashes(exe, files)
        t = time.time() - t
        bad = [f for f in files if h.get(f["I"]) != want[f["I"]]]
        say("%-10s wrong content: %d in %.1f s (zero after compressed: %d, split unit: %d, none of these: %d)" % (
            exe, len(bad), t, sum(kind[f["I"]]["zero after compressed"] > 0 for f in bad), sum(kind[f["I"]]["split"] > 0 for f in bad),
            sum(kind[f["I"]]["zero after compressed"] == 0 and kind[f["I"]]["split"] == 0 for f in bad)))
        for f in bad[:6]:
            say("    ", f["S"], f["Size"], kind[f["I"]])


# --- Small cases and event logs
volume("s", 400, "S")
U = 65536
text = lambda n, tag: "".join("%s line of text number %06d\r\n" % (tag, i) for i in range(n // 20 + 1)).encode()[:n]
rnd = random.Random(1).randbytes(U)
zero = bytes(U)
T = [text(U, "unit%d" % i) for i in range(8)]
cases = {
    "text_zero_text": T[0] + zero + T[1] + T[2], "random_zero_text": rnd + zero + T[1] + T[2], "zero_text": zero + T[1] + T[2],
    "text_zerotail": T[0] + T[1] + zero * 3, "text_zerotail_short": T[0] + T[1] + zero + bytes(1000), "random_zerotail": T[0] + rnd + zero * 3,
    "text_text": T[0] + T[1] + T[2] + text(20000, "end"), "text_random_text": T[0] + rnd + T[2], "text_7zero_text": T[0] + zero * 7 + T[1] + T[2],
    "text_16zero_text": T[0] + zero * 16 + T[1] + T[2], "only_zero": zero * 4, "text_zero_text_zero_text": T[0] + zero + T[1] + zero * 2 + T[2] + zero,
}
os.makedirs(r"S:\c")
sh("compact", "/c", "/q", r"S:\c")
small = []
for n, d in cases.items():
    open("S:\\c\\" + n, "wb").write(d)
    small.append(dict(I=n, P="S:\\c\\" + n, S=n, Size=len(d)))
sh("wevtutil", "epl", "System", r"C:\cmp\Exported.evtx")
for p in sorted(glob.glob(r"C:\Windows\System32\winevt\Logs\*.evtx")) + [r"C:\cmp\Exported.evtx"]:
    try:
        d = open(p, "rb").read()
        if len(d) > 20 << 20:
            continue
        n = os.path.basename(p)
        open("S:\\c\\" + n, "wb").write(d)
        small.append(dict(I=n, P="S:\\c\\" + n, S=n, Size=len(d)))
    except OSError as e:
        pass
flush("S")
check("small cases", small[:len(cases)])
logs = small[len(cases):]
check("event logs", logs)
json.dump(logs, open(W + r"\l.json", "w"))
ev = {}
for exe, acc in ((EXES[0], "file"),) + tuple((x, "ntfs") for x in EXES):
    rows, err = query(exe, '''
LET Files = SELECT * FROM parse_json_array(data=read_file(filename=List, length=100000000))
SELECT I, { SELECT count() AS C FROM parse_evtx(filename=P, accessor="%s") GROUP BY 1 } AS N FROM Files''' % acc, "List=" + W + r"\l.json")
    ev[exe, acc] = {x["I"]: x["N"] or 0 for x in rows}
base = ev[EXES[0], "file"]
say("events with the file API: %d in %d logs" % (sum(base.values()), sum(v > 0 for v in base.values())))
for k in [(x, "ntfs") for x in EXES]:
    d = ev[k]
    say("events with raw NTFS, %s: %d, logs that differ: %d %s" % (k[0], sum(d.values()), sum(d.get(i, 0) != base[i] for i in base),
        [(i, base[i], d.get(i, 0)) for i in base if d.get(i, 0) != base[i]][:5]))

# upload() keeps the holes in an index file
for n in ("text_zero_text", "text_zerotail", "random_zero_text"):
    for exe in EXES:
        o = r"C:\cmp\up_%s_%s" % (n, exe[:-4])
        os.makedirs(o, exist_ok=True)
        query_out = sh(os.path.join(OUT, exe), "query", "SELECT upload(accessor='ntfs', file=F, name='x') AS U FROM scope()", "--env", "F=S:\\c\\" + n, "--dump_dir", o, "--format", "jsonl")
        got = [os.path.join(r, f) for r, _, fs in os.walk(o) for f in fs]
        data = b"".join(open(g, "rb").read() for g in got if not g.endswith(".idx"))
        idx = [[json.loads(l) for l in open(g) if l.strip()] for g in got if g.endswith(".idx")]
        full = bytearray(len(cases[n]))
        if idx:
            for r in idx[0]:
                full[r["original_offset"]:r["original_offset"] + r["file_length"]] = data[r["file_offset"]:r["file_offset"] + r["file_length"]]
        else:
            full = data
        say("upload %-18s %-10s right: %s (%d bytes stored, index %s)" % (n, exe, bytes(full) == cases[n], len(data), bool(idx)))

# Uploads of event logs, with the holes put back from the index
for exe in EXES:
    wrong = lost = 0
    for n, f in enumerate(logs[:60]):
        o = r"C:\cmp\ul_%s_%d" % (exe[:-4], n)
        os.makedirs(o, exist_ok=True)
        sh(os.path.join(OUT, exe), "query", "SELECT upload(accessor='ntfs', file=F, name='x') AS U FROM scope()", "--env", "F=" + f["P"], "--dump_dir", o, "--format", "jsonl")
        got = [os.path.join(r, x) for r, _, fs in os.walk(o) for x in fs]
        data = b"".join(open(g, "rb").read() for g in got if not g.endswith(".idx"))
        idx = [[json.loads(l) for l in open(g) if l.strip()] for g in got if g.endswith(".idx")]
        full = bytearray(f["Size"])
        if idx:
            for r in idx[0]:
                full[r["original_offset"]:r["original_offset"] + r["file_length"]] = data[r["file_offset"]:r["file_offset"] + r["file_length"]]
        else:
            full = data
        wrong += bytes(full) != open(f["P"], "rb").read()
    say("uploads of %d event logs, %s: %d wrong" % (len(logs[:60]), exe, wrong))

# --- Real files on C:
os.makedirs(W + r"\c", exist_ok=True)
sh("compact", "/c", "/q", W + r"\c")
files = copy(pick(70000, 9000000, 1200) + pick(1, 70000, 150), W + r"\c")
flush("C")
check("real files with compression", files)

# --- Real files with compression on a volume where the free space is in small pieces
volume("v", 1200, "V")
os.makedirs(r"V:\fill")
rng = random.Random(2)
n = 0
try:
    while True:
        with open(r"V:\fill\%d" % n, "wb") as f:
            f.write(b"x" * 4096 * rng.randint(1, 24))
        n += 1
except OSError:
    pass
for i in range(0, n, 2):
    try:
        os.unlink(r"V:\fill\%d" % i)
    except OSError:
        pass
os.makedirs(r"V:\c")
sh("compact", "/c", "/q", r"V:\c")
frag = copy(pick(70000, 4000000, 400), r"V:\c")
os.makedirs(r"V:\n")
plain = copy(pick(70000, 4000000, 100), r"V:\n")
flush("V")
check("real files with compression, fragmented", frag)
check("real files without compression, fragmented", plain)
