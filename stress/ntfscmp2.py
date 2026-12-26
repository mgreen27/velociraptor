# Part 1: small volume with compressed files that have zero filled parts, kept for later
# Part 2: is the content of real compressed files right through raw NTFS
# Part 3: YARA hits through raw NTFS against the file API
import collections, hashlib, json, os, subprocess, sys, time

sys.argv = ["x"]
src = open(r"X:\stress\ntfscmp.py").read()
exec(src[:src.index("os.makedirs(W + r\"\\c\", exist_ok=True)")])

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
rule Size { condition: filesize % 1000 < 500 }
'''
Q = Q.replace("number=100000", "number=1000")
md5 = lambda d: hashlib.md5(d).hexdigest()
os.makedirs(W, exist_ok=True)


def diskpart(text):
    open(W + r"\dp.txt", "w").write(text)
    say(sh("diskpart", "/s", W + r"\dp.txt").stdout.strip()[-120:])


def hashes(exe, acc, files):
    json.dump(files, open(W + r"\h.json", "w"))
    r = sh(os.path.join(OUT, exe), "query", '''
LET Files = SELECT * FROM parse_json_array(data=read_file(filename=List, length=100000000))
SELECT I, Size, hash(path=P, accessor="%s").MD5 AS H, stat(filename=P, accessor="%s").Size AS S FROM Files''' % (acc, acc),
           "--env", "List=" + W + r"\h.json", "--format", "jsonl", timeout=900)
    d = {x["I"]: (x["H"], x["S"]) for x in map(json.loads, filter(lambda l: l.startswith("{"), r.stdout.splitlines()))}
    if len(d) != len(files):
        say("rows", len(d), r.stderr[-800:])
    return d


# --- Part 1
diskpart(r"""create vdisk file=C:\cmp\small.vhd maximum=24 type=fixed
select vdisk file=C:\cmp\small.vhd
attach vdisk
create partition primary
format fs=ntfs quick label=SMALL
assign letter=S
""")
U = 65536
text = lambda n, tag: (("%s line of text number %%06d\r\n" % tag) * (n // 24 + 1) % tuple(range(n // 24 + 1))).encode()[:n]
rnd = os.urandom(U)
zero = bytes(U)
T = [text(U, "unit%d" % i) for i in range(8)]
cases = {
    "text_zero_text.bin": T[0] + zero + T[1] + T[2],
    "text_2zero_text.bin": T[0] + zero * 2 + T[1],
    "random_zero_text.bin": rnd + zero + T[1] + T[2],
    "zero_text.bin": zero + T[1] + T[2],
    "text_zerotail.bin": T[0] + T[1] + zero * 3,
    "text_zerotail_short.bin": T[0] + T[1] + zero + bytes(1000),
    "random_zerotail.bin": T[0] + rnd + zero * 3,
    "text_text.bin": T[0] + T[1] + T[2] + text(20000, "end"),
    "text_random_text.bin": T[0] + rnd + T[2],
    "text_smallzero.bin": T[0] + T[1][:1000] + bytes(U - 1000) + T[2],
    "text_7zero_text.bin": T[0] + zero * 7 + T[1] + T[2],
    "text_16zero_text.bin": T[0] + zero * 16 + T[1] + T[2],
}
os.makedirs(r"S:\c")
sh("compact", "/c", "/q", r"S:\c")
for n, d in cases.items():
    open("S:\\c\\" + n, "wb").write(d)
logs = [p for p in (r"C:\Windows\System32\winevt\Logs\Setup.evtx", r"C:\Windows\System32\winevt\Logs\Windows PowerShell.evtx",
                    r"C:\Windows\System32\SysFxUI.dll") if os.path.exists(p)]
for p in logs:
    try:
        cases[os.path.basename(p)] = open(p, "rb").read()
        open("S:\\c\\" + os.path.basename(p), "wb").write(cases[os.path.basename(p)])
    except OSError as e:
        say(p, e)
sh("powershell", "-c", "Write-VolumeCache S")
time.sleep(3)
small = [dict(I=n, P="S:\\c\\" + n, Size=len(d)) for n, d in cases.items()]
h = hashes("new.exe", "ntfs", small)
say("== small volume")
for n, d in cases.items():
    e = sh("fsutil", "file", "queryextents", "S:\\c\\" + n).stdout.split("\n")
    say("%-28s size %8d  raw NTFS content right: %-5s size there %s  extents %s" % (
        n, len(d), h.get(n, (0, 0))[0] == md5(d), h.get(n, (0, 0))[1],
        [" ".join(x.split()) for x in e if "LCN" in x][:6]))
json.dump({n: [len(d), md5(d)] for n, d in cases.items()}, open(r"X:\output\small.json", "w"))
diskpart(r"""select vdisk file=C:\cmp\small.vhd
detach vdisk
""")
import shutil, gzip
with open(W + r"\small.vhd", "rb") as f, gzip.open(r"X:\output\small.vhd.gz", "wb", 9) as g:
    shutil.copyfileobj(f, g)

# --- Part 2
os.makedirs(W + r"\c", exist_ok=True)
sh("compact", "/c", "/q", W + r"\c")
files = copy(pick(70000, 9000000, 1200) + pick(1, 70000, 150), W + r"\c")
say(sh("compact", "/q", W + r"\c").stdout.strip()[-300:])
sh("powershell", "-c", "Write-VolumeCache C")
time.sleep(5)
want = {f["I"]: md5(open(f["P"], "rb").read()) for f in files}
hol = {f["I"]: holes(f["P"]) for f in files}
h = hashes("new.exe", "ntfs", files)
bad = [f for f in files if h.get(f["I"], (0, 0))[0] != want[f["I"]]]
say("== content through raw NTFS: %d compressed files, wrong: %d" % (len(files), len(bad)))
say("files with zero units:", sum(sum(v) > 0 for v in hol.values()), "of these wrong:", sum(sum(hol[f["I"]]) > 0 for f in bad))
for f in bad[:20]:
    say("   ", f["S"], f["Size"], "size there", h.get(f["I"], (0, 0))[1], "holes", hol[f["I"]])

# --- Part 3
diskpart(r"""create vdisk file=C:\cmp\v.vhd maximum=1200 type=expandable
select vdisk file=C:\cmp\v.vhd
attach vdisk
create partition primary
format fs=ntfs quick label=TEST
assign letter=V
""")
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
compare("fragmented", frag, W + r"\v.json")
compare("compressed", files, W + r"\c.json")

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
