"""Apply a small change so that a warm build has something to rebuild.

usage: scenario.py none|artifact|leaf|core
"""
import sys

CHANGES = {
    "none": None,
    # What an artifact-only pull request looks like to the compiler.
    "artifact": ("artifacts/definitions/Windows/System/Pslist.yaml",
                 "\n# timing experiment\n"),
    # A Go package that few others import.
    "leaf": ("vql/parsers/ci_bench.go",
             "package parsers\n\nvar CiBenchMarker = \"timing experiment\"\n"),
    # A Go package that nearly everything imports.
    "core": ("utils/ci_bench.go",
             "package utils\n\nvar CiBenchMarker = \"timing experiment\"\n"),
}
change = CHANGES[sys.argv[1]]
if change:
    with open(change[0], "ab") as fd:
        fd.write(change[1].encode("ascii"))
print("scenario", sys.argv[1], change and change[0])
