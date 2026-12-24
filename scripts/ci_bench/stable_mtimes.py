"""Give every tracked file a modification time derived from its content.

`go test` reuses a cached result only when the files that the test opened have
the same size and modification time as before. A fresh checkout gives every
file a new time, so on CI nothing that reads a fixture is ever reused. The
time set here depends only on the git blob id: it is the same on every
checkout and changes when the content changes.
"""
import os
import subprocess

BASE = 1500000000
count = 0
listing = subprocess.run(["git", "ls-files", "-s", "-z"], check=True,
                         capture_output=True).stdout.decode("utf8")
dirs = set()
for entry in listing.split("\0"):
    if not entry:
        continue
    meta, name = entry.split("\t", 1)
    mode, blob, _ = meta.split(" ")
    if mode not in ("100644", "100755") or not os.path.isfile(name):
        continue
    stamp = BASE + int(blob[:7], 16) % 200000000
    os.utime(name, (stamp, stamp))
    count += 1
    while os.path.dirname(name):
        name = os.path.dirname(name)
        dirs.add(name)
# The tests also stat directories. Give them all one fixed time: a new or
# deleted file changes the listing, which go test checks separately.
for name in dirs:
    try:
        os.utime(name, (BASE, BASE))
    except OSError:
        pass
print("stable modification times on %d files, %d directories" % (count, len(dirs)))
