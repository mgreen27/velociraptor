"""How long does it take until a new event is in the log file on disk?"""
import subprocess, sys, time, random, shutil, os
LOG = r"C:\Windows\System32\winevt\Logs\System.evtx"


def on_disk(name, path=LOG):
    with open(path, "rb") as fd:
        return name.encode("utf-16-le") in fd.read()


def run(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, errors="replace")
    return p.returncode, (p.stdout + p.stderr).strip()[:200]


def create(name):
    return run('sc.exe create %s binPath= "%%COMSPEC%% /Q /c echo probe"' % name)


def wait(name, limit=150):
    start = time.time()
    while time.time() - start < limit:
        if on_disk(name):
            return round(time.time() - start, 1)
        time.sleep(0.5)
    return None


mode = sys.argv[1]
print("size", os.path.getsize(LOG))
tricks = {
    "natural": None,
    "query": "wevtutil.exe qe System /c:1 /rd:true",
    "export": r"wevtutil.exe epl System C:\tmp\probe_%d.evtx",
    "config": "wevtutil.exe sl System /ms:%d",
    "volume": "powershell -c Write-VolumeCache C",
    "clear": None,
}
for i in range(int(sys.argv[2])):
    name = "Probe%s%d" % (mode, i)
    time.sleep(random.uniform(0, 5))
    if mode == "clear":
        run("wevtutil.exe cl System")
    rc, out = create(name)
    time.sleep(0.5)
    if tricks[mode]:
        cmd = tricks[mode]
        if mode == "export":
            cmd = cmd % i
        if mode == "config":
            cmd = cmd % (20971520 + 65536 * (i + 1))
        t = time.time()
        r = run(cmd)
        print("  trick", mode, "rc", r[0], "%.1fs" % (time.time() - t), r[1][:80] if r[0] else "")
    print(mode, i, "create rc", rc, "on disk after", wait(name), "s", flush=True)
