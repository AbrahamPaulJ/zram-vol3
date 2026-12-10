# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Runs stock Linux plugins with and without the zram layer and compares their output line by line.

Any line that differs must be explained as newly readable data (a swapped page that now reads);
anything else is a side effect of the layer. Each run gets its own Volatility cache directory
(runs that share one in parallel fail with ``sqlite3.OperationalError: database is locked``).

Usage (WSL or Linux)::

    python3 tools/side_effects.py --vol VOL --symbols SYMBOL_DIR --workers 3 \\
        --sample NAME=IMAGE [--sample ...] --work WORK_DIR --out results/side_effects.json
    python3 tools/side_effects.py --compare-only --work WORK_DIR --out results/side_effects.json

``WORK_DIR`` keeps every output (``SAMPLE__PLUGIN__on|off.out`` and ``.err``).
"""

import argparse
import collections
import concurrent.futures
import json
import os
import shutil
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGINS = os.path.abspath(os.path.join(HERE, "..", "plugins"))

STOCK_PLUGINS = [
    "linux.pslist.PsList",
    "linux.pstree.PsTree",
    "linux.psaux.PsAux",
    "linux.lsmod.Lsmod",
    "linux.bash.Bash",
    "linux.envars.Envars",
    "linux.proc.Maps",
    "linux.sockstat.Sockstat",
    "linux.lsof.Lsof",
    "linux.mountinfo.MountInfo",
    "linux.kmsg.Kmsg",
    "linux.malware.check_syscall.Check_syscall",
    "linux.malware.check_modules.Check_modules",
    "linux.malware.check_idt.Check_idt",
    "linux.malware.check_creds.Check_creds",
    "linux.malware.hidden_modules.Hidden_modules",
    "linux.malware.malfind.Malfind",
    "linux.malware.tty_check.Tty_Check",
    "linux.malware.keyboard_notifiers.Keyboard_notifiers",
    "linux.malware.netfilter.Netfilter",
    "linux.malware.process_spoofing.ProcessSpoofing",
    "linux.malware.modxview.Modxview",
    "linux.tracing.ftrace.CheckFtrace",
    "linux.elfs.Elfs",
    "linux.library_list.LibraryList",
    "linux.capabilities.Capabilities",
    "linux.kthreads.Kthreads",
    "linux.ip.Addr",
    "linux.ip.Link",
    "linux.boottime.Boottime",
    "linux.pidhashtable.PIDHashTable",
    "linux.ptrace.Ptrace",
    "linux.pscallstack.PsCallStack",
    "linux.ebpf.EBPF",
    "linux.iomem.IOMem",
    "linux.pagecache.Files",
    "linux.vmcoreinfo.VMCoreInfo",
]


def run(job):
    vol, symbols, work, sample, image, plugin, mode = job
    name = f"{sample}__{plugin}__{mode}"
    cache = os.path.join(work, "cache", name)
    os.makedirs(cache, exist_ok=True)  # vol fails on a --cache-path that does not exist
    cmd = [vol, "-q", "--cache-path", cache, "-p", PLUGINS, "-s", symbols, "-f", image]
    if mode == "off":
        cmd.append("--zram-disable")
    cmd.append(plugin)
    started = time.time()
    with open(os.path.join(work, name + ".out"), "wb") as out, open(
        os.path.join(work, name + ".err"), "wb"
    ) as err:
        returncode = subprocess.run(cmd, stdout=out, stderr=err).returncode
    shutil.rmtree(cache, ignore_errors=True)
    return name, returncode, round(time.time() - started, 1)


def compare(work):
    pairs = collections.defaultdict(dict)
    for name in os.listdir(work):
        if name.endswith(".out"):
            sample, plugin, mode = name[:-4].split("__")
            pairs[(sample, plugin)][mode] = os.path.join(work, name)
    rows = []
    for (sample, plugin), modes in sorted(pairs.items()):
        row = {"sample": sample, "plugin": plugin}
        if set(modes) != {"on", "off"}:
            row["status"] = "incomplete"
            rows.append(row)
            continue
        lines, failed = {}, False
        for mode, path in modes.items():
            with open(path, "rb") as handle:
                lines[mode] = handle.read().decode("utf-8", "replace").splitlines()
            with open(path[:-4] + ".err", "rb") as handle:
                failed |= b"Unable to validate" in handle.read()
        only_on = collections.Counter(lines["on"]) - collections.Counter(lines["off"])
        only_off = collections.Counter(lines["off"]) - collections.Counter(lines["on"])
        row.update(
            {
                "status": "run failed"
                if failed
                else ("identical" if not only_on and not only_off else "differs"),
                "lines_stock": len(lines["off"]),
                "lines_with_layer": len(lines["on"]),
                "lines_only_with_layer": sorted(only_on.elements())[:20],
                "lines_only_stock": sorted(only_off.elements())[:20],
            }
        )
        rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--vol")
    parser.add_argument("--symbols")
    parser.add_argument("--workers", type=int, default=3)
    parser.add_argument("--sample", action="append", default=[])
    parser.add_argument("--work", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--compare-only", action="store_true")
    args = parser.parse_args()

    runs = {}
    if not args.compare_only:
        os.makedirs(args.work, exist_ok=True)
        samples = dict(item.split("=", 1) for item in args.sample)
        jobs = [
            (args.vol, args.symbols, args.work, sample, image, plugin, mode)
            for plugin in STOCK_PLUGINS
            for sample, image in samples.items()
            for mode in ("on", "off")
        ]
        with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
            for name, returncode, seconds in pool.map(run, jobs):
                runs[name] = {"returncode": returncode, "seconds": seconds}
                print(f"{name:80s} rc={returncode} {seconds:7.1f} s", flush=True)
    rows = compare(args.work)
    summary = collections.Counter((row["sample"], row["status"]) for row in rows)
    report = {
        "plugins": len(STOCK_PLUGINS),
        "summary": {
            f"{sample} {status}": count for (sample, status), count in summary.items()
        },
        "rows": rows,
        "runs": runs,
    }
    with open(args.out, "w") as handle:
        json.dump(report, handle, indent=1)
    for key, count in sorted(report["summary"].items()):
        print(f"{key}: {count}")


if __name__ == "__main__":
    main()
