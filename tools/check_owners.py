# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Checks the slot owner columns of linux.zram.Slots against ground truth.

Runs ``vol ... linux.zram.Slots -r json`` once (every used slot of every zram device, one row
per owner) and checks, depending on the truth given:

* ``--marker marker.json`` (samples A, B, C): every swapped marker page's slot (pagemap type and
  offset, recorded in the guest) has an owner row with the marker PID and the page's exact
  virtual address, and the slot's SHA-256 equals the fill-time SHA-256 of the page;
* ``--probe TRUTH_DIR`` (U3 probe images): every probe page that the guest saw out of core
  (``mincore``) has a slot owned by the probe file (path) at that page index, and the slot's
  SHA-256 equals the fill-time hash;

and in both cases records the cgroup of those slots and, for the whole image, the number of used
slots per owner kind (process, shmem file, swap cache only, unattributed).

Usage::

    python3 tools/check_owners.py IMAGE SYMBOL_DIR (--marker M.json | --probe DIR)
        --cache-path DIR --json OUT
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


def flatten(rows):
    for row in rows:
        children = row.pop("__children", [])
        yield row
        yield from flatten(children)


def probe_path(obj):
    if obj.get("path"):
        return obj["path"]
    link = obj["fd_link"]
    return link[: -len(" (deleted)")] if link.endswith(" (deleted)") else link


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("image")
    parser.add_argument("symbols")
    parser.add_argument("--marker")
    parser.add_argument("--probe")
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
    if not (args.marker or args.probe):
        sys.exit("give --marker or --probe")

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
        "linux.zram.Slots",
    ]
    started = time.perf_counter()
    done = subprocess.run(command, capture_output=True, text=True)
    seconds = round(time.perf_counter() - started, 1)
    if done.returncode:
        print(done.stderr[-3000:], file=sys.stderr)
    rows = list(flatten(json.loads(done.stdout)))
    by_slot = collections.defaultdict(list)
    for row in rows:
        by_slot[(row["Swap type"], row["Slot"])].append(row)
    kinds = collections.Counter()
    for owners in by_slot.values():
        kinds[owners[0]["Owner"]] += 1
    shared = sum(1 for owners in by_slot.values() if len(owners) > 1)
    result = {
        "image": os.path.basename(args.image),
        "slots_seconds": seconds,
        "used_slots": len(by_slot),
        "owner_rows": len(rows),
        "slots_by_first_owner_kind": dict(kinds),
        "slots_with_several_owners": shared,
        "slots_not_owned_by_a_page": [
            [
                key[0],
                key[1],
                owners[0]["Owner"],
                owners[0]["Cgroup"],
                owners[0]["State"],
            ]
            for key, owners in sorted(by_slot.items())
            if owners[0]["Owner"] not in ("process", "shmem file")
        ][:50],
        "cgroups_all_slots": dict(
            collections.Counter(str(owners[0]["Cgroup"]) for owners in by_slot.values())
        ),
    }

    if args.marker:
        with open(args.marker) as handle:
            truth = json.load(handle)
        pid = truth["pid"]
        counts = collections.Counter()
        cgroups = collections.Counter()
        failures = []
        for page in truth["pages"]:
            if page["state"] != "swapped":
                continue
            counts["swapped"] += 1
            key = (page["swap_type"], page["swap_offset"])
            owners = by_slot.get(key, [])
            vaddr = int(page["vaddr"], 16)
            if any(o["PID"] == pid and o["Virtual address"] == vaddr for o in owners):
                counts["owner_pid_and_address"] += 1
            elif len(failures) < 20:
                failures.append({"page": page["i"], "slot": key, "owners": owners[:3]})
            if owners and owners[0]["SHA-256"] == page["sha256"]:
                counts["slot_sha256_match"] += 1
            if owners:
                cgroups[str(owners[0]["Cgroup"])] += 1
        result.update(
            {
                "truth": "marker",
                "pid": pid,
                "marker_swapped_pages": counts["swapped"],
                "marker_owner_pid_and_address": counts["owner_pid_and_address"],
                "marker_slot_sha256_match": counts["slot_sha256_match"],
                "marker_cgroups": dict(cgroups),
                "failures": failures,
            }
        )
        print(
            f"marker pages swapped {counts['swapped']}: owner PID {pid} + address "
            f"{counts['owner_pid_and_address']}, slot hash {counts['slot_sha256_match']}, "
            f"cgroups {dict(cgroups)}"
        )

    if args.probe:
        with open(os.path.join(args.probe, "probe.json")) as handle:
            probe = json.load(handle)
        with open(os.path.join(args.probe, "truth.json")) as handle:
            truth = {o["object"]: o for o in json.load(handle)["objects"]}
        by_file_page = {}
        for row in rows:
            if row["Owner"] == "shmem file":
                by_file_page[(row["File"], row["File page"])] = row
        objects = {}
        totals = collections.Counter()
        for obj in probe["objects"]:
            path = probe_path(obj)
            mincore = truth[obj["object"]]["mincore"]
            info = collections.Counter()
            cgroups = collections.Counter()
            for i in range(obj["npages"]):
                row = by_file_page.get((path, i))
                if not mincore[i]:
                    info["truth_swapped"] += 1
                    if row is not None:
                        info["attributed"] += 1
                        if row["SHA-256"] == obj["sha256"][i]:
                            info["slot_sha256_match"] += 1
                        cgroups[str(row["Cgroup"])] += 1
                elif row is not None:
                    info["attributed_but_resident"] += 1
            info = dict(info)
            info["cgroups"] = dict(cgroups)
            objects[obj["object"]] = info
            for key in ("truth_swapped", "attributed", "slot_sha256_match"):
                totals[key] += info.get(key, 0)
            print(f"{obj['object']:10s} {path}: {info}")
        result.update(
            {
                "truth": "probe",
                "probe_objects": objects,
                "probe_totals": dict(totals),
                "probe_slots_attributed": sum(
                    1 for row in rows if row["Owner"] == "shmem file"
                ),
            }
        )
        print("totals", dict(totals))
    print(
        f"{len(by_slot)} used slots in {seconds} s: {dict(kinds)}; {shared} with several owners"
    )
    if args.json:
        with open(args.json, "w") as handle:
            json.dump(result, handle, indent=1)


if __name__ == "__main__":
    main()
