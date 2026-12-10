# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Produces the README's before / after numbers: stock plugins with and without the zram layer.

Every run is an ordinary ``vol`` command line; "before" adds ``--zram-disable``, nothing else
changes. Results are compared with the ground truth recorded inside the guest and written to one
JSON file (the README quotes only numbers found there; ``tools/check_claims.py`` checks that).

Usage (WSL or Linux)::

    python3 tools/before_after.py --vol VOL --symbols SYMBOL_DIR \\
        --scenario IMAGE TRUTH_DIR --devices NAME IMAGE TRUTH_DIR [--devices ...] \\
        --rule vm/rules/toy_implant.yar --out results/before_after.json

``--scenario`` is sample D (an attacker bash session, an implant, redis; PIDs from
``TRUTH_DIR/pids.txt``). ``--devices`` compares ``linux.zram.Devices`` with the guest's
``mm_stat`` (``TRUTH_DIR/zram_state_predump.txt``) for any sample. Runs are sequential so the
timings are comparable; each run gets its own Volatility cache directory (concurrent runs that
share one fail with ``sqlite3.OperationalError: database is locked``).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGINS = os.path.abspath(os.path.join(HERE, "..", "plugins"))
PAGE = 4096


class Runner:
    def __init__(self, vol, symbols, image, workdir):
        self.vol, self.symbols, self.image, self.workdir = vol, symbols, image, workdir
        self.cache = os.path.join(workdir, "cache")
        os.makedirs(
            self.cache, exist_ok=True
        )  # vol fails on a --cache-path that does not exist
        self.runs = []

    def run(self, name, plugin, *args, layer=True, renderer="json", outdir=None):
        cmd = [
            self.vol,
            "-q",
            "--cache-path",
            self.cache,
            "-r",
            renderer,
            "-p",
            PLUGINS,
        ]
        cmd += ["-s", self.symbols, "-f", self.image]
        if outdir:
            cmd += ["-o", outdir]
        if not layer:
            cmd.append("--zram-disable")
        cmd += [plugin, *args]
        started = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True)
        seconds = round(time.perf_counter() - started, 1)
        record = {
            "name": name,
            "layer": layer,
            "seconds": seconds,
            "returncode": proc.returncode,
            "command": " ".join(cmd[1:]).replace(self.cache, "CACHE"),
        }
        self.runs.append(record)
        print(
            f"{name:28s} layer={'on ' if layer else 'off'} {seconds:6.1f} s rc={proc.returncode}"
        )
        if proc.returncode:
            sys.stderr.write(proc.stderr[-2000:])
            raise SystemExit(f"{name} failed")
        if renderer == "json":
            return json.loads(proc.stdout)
        return proc.stdout


def image_facts(image):
    digest = hashlib.sha256()
    with open(image, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 24), b""):
            digest.update(block)
    return {
        "file": os.path.basename(image),
        "bytes": os.path.getsize(image),
        "sha256": digest.hexdigest(),
    }


def flatten(rows):
    for row in rows:
        children = row.pop("__children", [])
        yield row
        yield from flatten(children)


def read_pids(truth_dir):
    with open(os.path.join(truth_dir, "pids.txt")) as handle:
        return {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", handle.read())}


def mm_stat(truth_dir):
    """Per zram device: the guest's mm_stat right before the dump (Documentation/admin-guide/blockdev/zram.rst)."""
    names = [
        "orig_data_size",
        "compr_data_size",
        "mem_used_total",
        "mem_limit",
        "mem_used_max",
    ]
    names += ["same_pages", "pages_compacted", "huge_pages", "huge_pages_since"]
    stats = {}
    with open(os.path.join(truth_dir, "zram_state_predump.txt")) as handle:
        device = "zram0"
        for line in handle:
            match = re.search(r"(zram\d+)", line)
            if match and "mm_stat" in line:
                device = match.group(1)
            if "mm_stat:" in line:
                values = [int(v) for v in line.split("mm_stat:")[1].split()]
                stats[device] = dict(zip(names, values))
    return stats


def devices(runner, truth_dir):
    rows = list(flatten(runner.run("devices", "linux.zram.Devices")))
    truth = mm_stat(truth_dir)
    out = []
    for row in rows:
        guest = truth.get(row["Device"], {})
        mine = {
            "same_pages": row["Same-filled"],
            "huge_pages": row["Huge"],
            "compr_data_size": row["Compressed bytes"],
            "pool_pages": row["Pool pages"],
            "pool_bytes": row["Pool pages"] * PAGE,
        }
        expected = {
            "same_pages": guest.get("same_pages"),
            "huge_pages": guest.get("huge_pages"),
            "compr_data_size": guest.get("compr_data_size"),
            "pool_pages": guest.get("mem_used_total", 0) // PAGE,
            "pool_bytes": guest.get("mem_used_total"),
        }
        out.append(
            {
                "device": row["Device"],
                "algorithm": row["Algorithm"],
                "plugin": mine,
                "mm_stat": expected,
                "equal": mine == expected,
            }
        )
    return out


def nonzero_pages(directory):
    pages = nonzero = 0
    for name in os.listdir(directory):
        with open(os.path.join(directory, name), "rb") as handle:
            while True:
                block = handle.read(PAGE)
                if not block:
                    break
                pages += 1
                nonzero += block.count(0) != len(block)
    return pages, nonzero


def scenario(runner, truth_dir, rule):
    pids = read_pids(truth_dir)
    with open(os.path.join(truth_dir, "commands_typed.txt")) as handle:
        typed = [line.rstrip("\n").split("\t", 1)[1] for line in handle if line.strip()]
    with open(os.path.join(truth_dir, "procs.json")) as handle:
        procs = json.load(handle)["processes"]
    with open(os.path.join(truth_dir, "strings_found.json")) as handle:
        strings = json.load(handle)["processes"]
    # Warm-up: the first run in a fresh cache directory builds Volatility's symbol cache.
    runner.run("warm-up", "linux.pslist.PsList", layer=False)
    result = {"pids": pids, "truth": {}}
    implant_hits = strings["implant"]["summary"]
    result["truth"] = {
        "commands_typed": len(typed),
        "implant_c2_url": implant_hits["c2_url"]["hits"],
        "implant_key": implant_hits["implant_key"]["hits"],
        "implant_rule_strings": implant_hits["c2_url"]["hits"]
        + implant_hits["implant_key"]["hits"],
        "implant_rule_strings_on_present_pages": implant_hits["c2_url"][
            "on_present_page"
        ]
        + implant_hits["implant_key"]["on_present_page"],
        "processes": {
            name: {"pid": p["pid"], **p["totals"]} for name, p in procs.items()
        },
    }

    # linux.bash.Bash on the attacker shell
    bash = {}
    for layer in (False, True):
        rows = list(
            flatten(
                runner.run(
                    "bash", "linux.bash.Bash", "--pid", str(pids["bash"]), layer=layer
                )
            )
        )
        commands = [row["Command"] for row in rows]
        bash["after" if layer else "before"] = {
            "rows": len(rows),
            "typed_commands_found": sum(1 for c in typed if c in commands),
            "other_rows": [c for c in commands if c not in typed],
        }
    result["bash"] = bash

    # linux.vmayarascan.VmaYaraScan on the implant
    yara = {}
    for layer in (False, True):
        rows = list(
            flatten(
                runner.run(
                    "vmayarascan",
                    "linux.vmayarascan.VmaYaraScan",
                    "--pid",
                    str(pids["implant"]),
                    "--yara-file",
                    rule,
                    layer=layer,
                )
            )
        )
        per_string = {}
        for row in rows:
            per_string[row["Component"]] = per_string.get(row["Component"], 0) + 1
        yara["after" if layer else "before"] = {
            "hits": len(rows),
            "per_string": per_string,
        }
    result["vmayarascan"] = yara

    # linux.proc.Maps --dump on the implant: pages that come out non-zero
    maps = {}
    for layer in (False, True):
        outdir = tempfile.mkdtemp(dir=runner.workdir)
        runner.run(
            "proc.Maps --dump",
            "linux.proc.Maps",
            "--pid",
            str(pids["implant"]),
            "--dump",
            layer=layer,
            outdir=outdir,
        )
        pages, nonzero = nonzero_pages(outdir)
        maps["after" if layer else "before"] = {
            "files": len(os.listdir(outdir)),
            "pages": pages,
            "nonzero_pages": nonzero,
        }
        shutil.rmtree(outdir)
    result["proc_maps_dump"] = maps

    # linux.zram.Coverage for the three processes
    rows = list(
        flatten(
            runner.run(
                "zram.Coverage",
                "linux.zram.Coverage",
                "--pid",
                *(str(pids[k]) for k in ("bash", "implant", "redis")),
            )
        )
    )
    result["coverage"] = {
        row["Comm"] + f" {row['PID']}": {
            "swapped": row["Swapped"],
            "recovered": row["Recovered"],
            "same_filled": row["Same-filled"],
            "compressed": row["Compressed"],
            "huge": row["Huge"],
            "in_swap_cache": row["In swap cache"],
        }
        for row in rows
    }

    # Plugins that should not change: arguments and environment come from resident pages here
    unchanged = {}
    for plugin in ("linux.psaux.PsAux", "linux.envars.Envars"):
        outputs = []
        for layer in (False, True):
            args = ["--pid", *(str(pids[k]) for k in ("bash", "implant", "redis"))]
            outputs.append(
                list(flatten(runner.run(plugin, plugin, *args, layer=layer)))
            )
        unchanged[plugin] = {
            "rows": len(outputs[1]),
            "identical": outputs[0] == outputs[1],
        }
    result["unchanged"] = unchanged

    # A plugin that reads no swapped page: the layer's fixed cost
    for layer in (False, True):
        runner.run("pslist", "linux.pslist.PsList", layer=layer)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--vol", required=True)
    parser.add_argument("--symbols", required=True)
    parser.add_argument("--scenario", nargs=2, metavar=("IMAGE", "TRUTH_DIR"))
    parser.add_argument(
        "--devices",
        nargs=3,
        action="append",
        default=[],
        metavar=("NAME", "IMAGE", "TRUTH_DIR"),
    )
    parser.add_argument(
        "--rule",
        default=os.path.join(HERE, "..", "..", "vm", "rules", "toy_implant.yar"),
    )
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    help_run = subprocess.run([args.vol, "-h"], capture_output=True, text=True)
    version = help_run.stdout + help_run.stderr
    report = {
        "volatility": re.search(r"Volatility 3 Framework ([\w.]+)", version).group(1)
        if "Volatility 3 Framework" in version
        else None,
        "python": sys.version.split()[0],
        "samples": {},
    }
    with tempfile.TemporaryDirectory() as workdir:
        if args.scenario:
            image, truth = args.scenario
            runner = Runner(args.vol, args.symbols, image, workdir)
            name = os.path.basename(image)
            report["samples"][name] = {"image": image_facts(image)}
            report["samples"][name]["scenario"] = scenario(
                runner, truth, os.path.abspath(args.rule)
            )
            report["samples"][name]["devices"] = devices(runner, truth)
            report["samples"][name]["runs"] = runner.runs
        for name, image, truth in args.devices:
            runner = Runner(args.vol, args.symbols, image, workdir)
            report["samples"].setdefault(name, {})["image"] = image_facts(image)
            report["samples"][name]["devices"] = devices(runner, truth)
            report["samples"][name]["runs"] = runner.runs
    with open(args.out, "w") as handle:
        json.dump(report, handle, indent=1)
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
