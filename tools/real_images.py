# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Sums the per-sample ``check_truth`` results of the lab images into one file.

Reads ``results/check_truth_A-6.8.json``, ``check_truth_B-7.0.0-43.json``, ``check_truth_C-6.1.json`` and
``check_truth_J-5.15.json`` and writes per-sample rows plus totals over the four kernels (6.8, 7.0, 6.1, 5.15). With ``--truth DIR``
(the samples' ground-truth folders), it also compares each ``results/<sample>.linux.zram.Devices.txt``
with the guest's ``mm_stat`` recorded right before the dump.

Usage::

    python tools/real_images.py results/real_images.json [--truth T]
"""

import argparse
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
RESULTS = os.path.join(ROOT, "results")

SAMPLES = [
    # name, result file, kernel, distribution
    ("A-6.8", "check_truth_A-6.8.json", "6.8.0-147-generic", "Ubuntu 24.04"),
    (
        "B-7.0.0-43",
        "check_truth_B-7.0.0-43.json",
        "7.0.0-43-generic",
        "Ubuntu 24.04 HWE",
    ),
    ("C-6.1", "check_truth_C-6.1.json", "6.1.0-58-cloud-amd64", "Debian 12"),
    ("J-5.15", "check_truth_J-5.15.json", "5.15.0-203-generic", "Ubuntu 22.04"),
]

DEVICE_COLUMNS = {
    "pages_stored": "Pages stored",
    "same_filled": "Same-filled",
    "huge": "Huge",
    "compressed_bytes": "Compressed bytes",
    "pool_pages": "Pool pages",
}


def read_devices(path):
    """Rows of a saved ``linux.zram.Devices`` run (tab separated, after the header line)."""
    with open(path, encoding="utf-8") as handle:
        lines = [line.rstrip("\n") for line in handle]
    start = next(i for i, line in enumerate(lines) if line.startswith("Swap type\t"))
    header = lines[start].split("\t")
    rows = {}
    for line in lines[start + 1 :]:
        cells = line.split("\t")
        if len(cells) != len(header):
            continue
        row = dict(zip(header, cells))
        rows[row["Device"]] = row
    return rows


def read_mm_stat(path):
    """``mm_stat`` per device from the guest's pre-dump state file (fields per the zram docs)."""
    stats = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            match = re.match(r"/sys/block/(zram\d+) mm_stat:\s+(.*)", line)
            if match:
                fields = [int(x) for x in match.group(2).split()]
                stats[match.group(1)] = {
                    "orig_data_size": fields[0],
                    "compr_data_size": fields[1],
                    "mem_used_total": fields[2],
                    "same_pages": fields[5],
                    "huge_pages": fields[7],
                }
    return stats


def compare_devices(sample, truth_dir):
    devices = read_devices(os.path.join(RESULTS, f"{sample}.linux.zram.Devices.txt"))
    guest = read_mm_stat(os.path.join(truth_dir, sample, "zram_state_predump.txt"))
    out = {}
    for name, stat in sorted(guest.items()):
        row = devices[name]
        expected = {
            "pages_stored": stat["orig_data_size"] // 4096,
            "same_filled": stat["same_pages"],
            "huge": stat["huge_pages"],
            "compressed_bytes": stat["compr_data_size"],
            "pool_pages": stat["mem_used_total"] // 4096,
        }
        layer = {key: int(row[column]) for key, column in DEVICE_COLUMNS.items()}
        out[name] = {
            "algorithm": row["Algorithm"],
            "guest_mm_stat": stat,
            "plugin": layer,
            "all_equal": layer == expected,
        }
    return out


def states(slot_states):
    """Slot states summed over page kinds: compressed / same-filled / huge."""
    out = {}
    for key, count in slot_states.items():
        state = key.split("/", 1)[1]
        out[state] = out.get(state, 0) + count
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("out")
    parser.add_argument(
        "--truth", help="directory holding the samples' ground-truth folders"
    )
    args = parser.parse_args()

    rows = []
    for name, filename, kernel, distribution in SAMPLES:
        with open(os.path.join(RESULTS, filename), encoding="utf-8") as handle:
            result = json.load(handle)
        devices = {
            label: f"{v['verified']}/{v['total']}"
            for label, v in sorted(result["by_device"].items())
        }
        rows.append(
            {
                "sample": name,
                "kernel": kernel,
                "distribution": distribution,
                "source": filename,
                "marker_pages": result["pages_total"],
                "marker_pages_verified": result["pages_verified"],
                "swapped": result["swapped_total"],
                "swapped_verified": result["swapped_verified"],
                "resident": result["pages_total"] - result["swapped_total"],
                "slot_states": states(result["slot_states"]),
                "encodings_index_above_0": result.get("encodings_index_above_0", {}),
                "by_device": devices,
                "zsmalloc_objects": result["zsmalloc_objects"],
                "spanning_objects": result["spanning_objects"],
                "encodings": result["encodings"],
                "swap_cache_hits": result["swap_cache_hits"],
                "swapped_pages_per_second": result["swapped_pages_per_second"],
                "failures": len(result["failures"]),
            }
        )

    def total(key):
        return sum(row[key] for row in rows)

    summary = {
        "samples": len(rows),
        "marker_pages": total("marker_pages"),
        "marker_pages_verified": total("marker_pages_verified"),
        "swapped": total("swapped"),
        "swapped_verified": total("swapped_verified"),
        "zsmalloc_objects": total("zsmalloc_objects"),
        "spanning_objects": total("spanning_objects"),
        "failures": total("failures"),
    }
    facts = {"totals": summary, "samples": rows}
    if args.truth:
        facts["devices_vs_mm_stat"] = {
            name: compare_devices(name, args.truth)
            for name, _, _, _ in SAMPLES
            if os.path.exists(os.path.join(RESULTS, f"{name}.linux.zram.Devices.txt"))
        }
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(facts, handle, indent=1)
    print(json.dumps(summary, indent=1))
    for name, devices in facts.get("devices_vs_mm_stat", {}).items():
        print(name, {dev: d["all_equal"] for dev, d in devices.items()})


if __name__ == "__main__":
    main()
