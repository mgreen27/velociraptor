"""Run the golden tests in parallel processes and report the time of each.

Measurement helper for the CI timing experiments. Splits the *.in.yaml files
of a directory into N directories of about equal cost and starts one golden
runner for each.

usage: golden_shards.py BINARY TESTDIR SRCDIR CONFIG SHARDS [WEIGHTS.json]
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

binary, testdir, srcdir, config, shards = sys.argv[1:6]
shards = int(shards)
weights = {}
if len(sys.argv) > 6:
    with open(sys.argv[6]) as fd:
        weights = {os.path.basename(k): v for k, v in json.load(fd).items()}

names = sorted(n for n in os.listdir(testdir) if n.endswith(".in.yaml"))
buckets = [[0.0, []] for _ in range(shards)]
for name in sorted(names, key=lambda n: -weights.get(n, 0.5)):
    bucket = min(buckets, key=lambda b: b[0])
    bucket[0] += weights.get(name, 0.5)
    bucket[1].append(name)

root = tempfile.mkdtemp(prefix="golden_shards")
procs = []
start = time.time()
for idx, (cost, members) in enumerate(buckets):
    path = os.path.join(root, "shard%d" % idx)
    os.mkdir(path)
    for name in members:
        for src in (name, name.replace(".in.", ".out.")):
            if os.path.exists(os.path.join(testdir, src)):
                shutil.copy(os.path.join(testdir, src), path)
    log = open(os.path.join(root, "shard%d.log" % idx), "wb")
    procs.append((idx, cost, members, log, subprocess.Popen(
        [binary, "-v", "golden", path, "--testonly",
         "--env", "srcDir=" + srcdir, "--config", config],
        stdout=log, stderr=subprocess.STDOUT)))

failed = 0
ends = {}
while len(ends) < len(procs):
    for idx, cost, members, log, proc in procs:
        if idx not in ends and proc.poll() is not None:
            ends[idx] = time.time() - start
    time.sleep(0.05)

for idx, cost, members, log, proc in procs:
    log.close()
    with open(log.name, "rb") as fd:
        text = fd.read().decode("utf8", "replace")
    races = text.count("WARNING: DATA RACE")
    bad = re.findall(r"^Failed (.+?):\r?$", text, re.M)
    new = re.findall(r"^New file for\s+(.+?):\r?$", text, re.M)
    print("shard %d: %3d files, planned %5.1fs, took %6.1fs, exit %s, races %d"
          % (idx, len(members), cost, ends[idx], proc.returncode, races))
    for name in bad:
        print("   mismatch:", os.path.basename(name))
    for name in new:
        print("   no .out file:", os.path.basename(name))
    if proc.returncode or bad:
        failed += 1
        print(text[-3000:])
print("TOTAL %d shards: %.1fs wall, %d shards failed"
      % (shards, time.time() - start, failed))
shutil.copytree(root, os.path.join(srcdir, "ci_bench_logs"), dirs_exist_ok=True,
                ignore=shutil.ignore_patterns("*.yaml"))
sys.exit(1 if failed else 0)
