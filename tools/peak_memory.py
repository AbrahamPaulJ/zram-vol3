# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Peak memory (resident set size) and wall time of linux.vmayarascan over every process, with
and without the zram layer.

Variants, run interleaved ``--runs`` times each:

- ``stock``: no plugin path (plain Volatility);
- ``layer``: this repository's plugins (the layer is installed by the automagic);
- ``earlier`` (with ``--earlier DIR``): the plugin directory of an earlier commit, for example
  ``git archive f8cadec plugins | tar -x -C /tmp/earlier`` then ``--earlier /tmp/earlier/plugins``.

Peak RSS is the child's own ``ru_maxrss`` (``os.wait4``), so Linux / WSL only.

Usage::

    python3 tools/peak_memory.py IMAGE SYMBOL_DIR RULES --cache-path DIR --json OUT [--runs 3]
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.abspath(os.path.join(HERE, "..", "plugins"))


def run(args, plugin_dir):
    command = [args.vol, "-q", "-r", "json", "--cache-path", args.cache_path]
    if plugin_dir:
        command += ["-p", plugin_dir]
    command += ["-s", args.symbols, "-f", args.image]
    command += ["linux.vmayarascan.VmaYaraScan", "--yara-file", args.rules]
    with tempfile.TemporaryFile() as out:
        started = time.perf_counter()
        child = subprocess.Popen(command, stdout=out, stderr=subprocess.DEVNULL)
        _, status, usage = os.wait4(child.pid, 0)
        seconds = time.perf_counter() - started
        child.returncode = os.waitstatus_to_exitcode(status)
        out.seek(0)
        rows = len(json.loads(out.read() or b"[]")) if child.returncode == 0 else None
    return {
        "seconds": round(seconds, 1),
        "peak_rss_mib": round(usage.ru_maxrss / 1024),  # ru_maxrss is in KiB on Linux
        "returncode": child.returncode,
        "rows": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("image")
    parser.add_argument("symbols")
    parser.add_argument("rules")
    parser.add_argument("--cache-path", required=True)
    parser.add_argument("--json", required=True)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--earlier", default=None, help="plugin directory to compare")
    parser.add_argument(
        "--vol",
        default=shutil.which("vol", path=os.path.dirname(sys.executable))
        or shutil.which("vol"),
    )
    args = parser.parse_args()

    variants = {"stock": None, "layer": PLUGIN_DIR}
    if args.earlier:
        variants["earlier"] = os.path.abspath(args.earlier)
    runs = {name: [] for name in variants}
    for index in range(args.runs):
        for name, plugin_dir in variants.items():
            result = run(args, plugin_dir)
            runs[name].append(result)
            print(f"run {index + 1} {name}: {result}", flush=True)

    summary = {}
    for name, results in runs.items():
        summary[name] = {
            "peak_rss_mib_max": max(r["peak_rss_mib"] for r in results),
            "seconds_median": sorted(r["seconds"] for r in results)[len(results) // 2],
            "rows": sorted({r["rows"] for r in results}, key=str),
        }
    facts = {
        "image": os.path.basename(args.image),
        "rules": os.path.basename(args.rules),
        "command": "linux.vmayarascan.VmaYaraScan over every process",
        "runs": runs,
        "summary": summary,
    }
    with open(args.json, "w") as handle:
        json.dump(facts, handle, indent=1)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
