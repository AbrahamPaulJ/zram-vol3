# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Cross-checks linux.zram.YaraScan (YARA over every zram slot, with owners) against stock
linux.vmayarascan.VmaYaraScan run per process through the zram layer.

Three runs, all with the zram plugins on the path:

1. ``linux.zram.YaraScan --yara-file RULES``: one row per (hit, owner);
2. ``linux.vmayarascan.VmaYaraScan --yara-file RULES``: hits in every process's VMAs (swapped
   pages read through the zram layer);
3. ``linux.zram.Pages``: every swapped page of every process (PID, virtual address).

Pass bar (paper section 6.9): every VmaYaraScan hit that lies in a
swapped page equals a YaraScan hit attributed to the same PID and virtual address, and every
YaraScan hit with a process owner is such a VmaYaraScan hit; YaraScan's other hits (shmem files,
swap cache only, unattributed) are listed. A match that crosses a page boundary is found per
process but not per slot (slots are separate pages): counted separately.

Usage::

    python3 tools/check_yara.py IMAGE SYMBOL_DIR RULES --cache-path DIR --json OUT
"""

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.abspath(os.path.join(HERE, "..", "plugins"))
PAGE = 4096


def flatten(rows):
    for row in rows:
        children = row.pop("__children", [])
        yield row
        yield from flatten(children)


def run(args, plugin_args):
    command = [
        args.vol,
        "-q",
        "-r",
        "json",
        "--cache-path",
        args.cache_path,
        "-p",
        PLUGIN_DIR,
        "-s",
        args.symbols,
        "-f",
        args.image,
    ] + plugin_args
    started = time.perf_counter()
    done = subprocess.run(command, capture_output=True, text=True)
    seconds = round(time.perf_counter() - started, 1)
    if done.returncode:
        print(done.stderr[-3000:], file=sys.stderr)
    return list(flatten(json.loads(done.stdout or "[]"))), seconds


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("image")
    parser.add_argument("symbols")
    parser.add_argument("rules")
    parser.add_argument(
        "--vol",
        # the vol next to this interpreter (an unactivated venv, Windows too), then PATH
        default=shutil.which("vol", path=os.path.dirname(sys.executable))
        or shutil.which("vol")
        or os.path.expanduser("~/.local/bin/vol"),
    )
    parser.add_argument("--cache-path", required=True)
    parser.add_argument("--json", default=None)
    args = parser.parse_args()
    rules = ["--yara-file", "file://" + os.path.abspath(args.rules)]

    ours, ours_seconds = run(args, ["linux.zram.YaraScan"] + rules)
    stock, stock_seconds = run(args, ["linux.vmayarascan.VmaYaraScan"] + rules)
    pages, pages_seconds = run(args, ["linux.zram.Pages"])

    swapped = {(row["PID"], row["Virtual address"]) for row in pages}
    stock_hits = collections.Counter()
    for row in stock:
        stock_hits[(row["PID"], row["Offset"], row["Rule"], row["Component"])] += 1
    ours_process = collections.Counter()
    other = collections.Counter()
    for row in ours:
        if row["Owner"] == "process":
            ours_process[
                (row["PID"], row["Virtual address"], row["Rule"], row["Component"])
            ] += 1
        else:
            other[row["Owner"]] += 1

    stock_swapped = {
        key: n
        for key, n in stock_hits.items()
        if (key[0], key[1] - key[1] % PAGE) in swapped
    }
    both = sum(min(n, ours_process.get(key, 0)) for key, n in stock_swapped.items())
    only_stock = {k: n for k, n in stock_swapped.items() if k not in ours_process}
    only_ours = {k: n for k, n in ours_process.items() if k not in stock_hits}
    crossing = {
        k: n
        for k, n in only_stock.items()
        if (k[0], k[1] - k[1] % PAGE + PAGE) in swapped
    }
    result = {
        "image": os.path.basename(args.image),
        "rules": os.path.basename(args.rules),
        "yarascan_rows": len(ours),
        "yarascan_process_hits": sum(ours_process.values()),
        "yarascan_other_owner_hits": dict(other),
        "vmayarascan_hits": sum(stock_hits.values()),
        "vmayarascan_hits_on_swapped_pages": sum(stock_swapped.values()),
        "found_by_both": both,
        "only_vmayarascan_on_swapped_pages": len(only_stock),
        "of_which_may_cross_a_page": len(crossing),
        "only_yarascan_process_hits": len(only_ours),
        "examples_only_vmayarascan": [list(k) for k in list(only_stock)[:10]],
        "examples_only_yarascan": [list(k) for k in list(only_ours)[:10]],
        "seconds": {
            "zram.YaraScan": ours_seconds,
            "VmaYaraScan": stock_seconds,
            "zram.Pages": pages_seconds,
        },
        "swapped_pages": len(swapped),
    }
    print(
        json.dumps(
            {k: v for k, v in result.items() if not k.startswith("examples")}, indent=1
        )
    )
    if args.json:
        with open(args.json, "w") as handle:
            json.dump(result, handle, indent=1)


if __name__ == "__main__":
    main()
