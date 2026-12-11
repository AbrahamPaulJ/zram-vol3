# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Sums the U1 and U3 checks into one file, so the README and the paper quote totals from a result.

Reads ``results/check_shmem_U3-probe-*.json`` (tools/check_shmem.py), ``results/check_owners_*.json``
(tools/check_owners.py) and ``results/check_yara_D-6.8.json`` (tools/check_yara.py); runs no image.

Usage: python tools/u1u3_summary.py results/u1u3_summary.json
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")

PROBES = {"6.1": "U3-probe-6.1", "6.8": "U3-probe-6.8", "7.0": "U3-probe-7.0"}
MARKERS = {"A": "A-6.8", "B": "B-7.0.0-43", "C": "C-6.1", "J": "J-5.15"}


def load(name):
    with open(os.path.join(RESULTS, name), encoding="utf-8") as handle:
        return json.load(handle)


def pct(part, whole):
    return round(100.0 * part / whole, 1) if whole else None


def shmem():
    out, totals = (
        {},
        {"objects": 0, "objects_found": 0, "pages": 0, "pages_hash_equal": 0},
    )
    totals.update({"swapped": 0, "swapped_hash_equal": 0, "stock_swapped_recovered": 0})
    totals.update({"stock_pages_by_path": 0, "stock_pages_given_inode": 0})
    totals.update({"memfds": 0, "memfds_listed_by_stock": 0})
    for kernel, name in PROBES.items():
        data = load(f"check_shmem_{name}.json")
        objects = data["objects"]
        stock = data["stock_pagecache"]
        memfds = [key for key, obj in objects.items() if obj["Kind"] == "memfd"]
        large_value_pages = sum(
            pages
            for obj in objects.values()
            for order, pages in obj["entry_orders_pages"].items()
            if order.startswith("value:") and order != "value:0"
        )
        row = {
            "objects": len(objects),
            "objects_found": sum(1 for obj in objects.values() if obj["rows"] == 1),
            "pages": data["totals"]["pages"],
            "pages_hash_equal": data["totals"]["dump_match"],
            "swapped": data["totals"]["swapped_truth"],
            "swapped_hash_equal": data["totals"]["swapped_match"],
            "state_equal_mincore": data["totals"]["state_match"],
            "pages_hash_equal_pct": pct(
                data["totals"]["dump_match"], data["totals"]["pages"]
            ),
            "swapped_in_large_value_entries": large_value_pages,
            "memfds": len(memfds),
            "memfds_listed_by_stock": sum(
                1 for key in memfds if stock[key].get("listed_by_Files")
            ),
            "stock_pages_by_path": stock["pages_hash_match_by_path_total"],
            "stock_pages_given_inode": stock["pages_hash_match_given_inode_total"],
            "stock_swapped_recovered": stock[
                "swapped_pages_hash_match_given_inode_total"
            ],
            "shmemfiles_seconds": data["shmemfiles_seconds"],
            "shmempages_seconds": data["shmempages_seconds"],
        }
        out[kernel] = row
        for key in totals:
            totals[key] += row[key]
    totals["pages_hash_equal_pct"] = pct(totals["pages_hash_equal"], totals["pages"])
    totals["swapped_hash_equal_pct"] = pct(
        totals["swapped_hash_equal"], totals["swapped"]
    )
    return {"per_kernel": out, "totals": totals}


def owners():
    out = {}
    totals = {
        "truth_swapped": 0,
        "attributed": 0,
        "slot_sha256_match": 0,
        "used_slots": 0,
    }
    totals.update({"unattributed_slots": 0, "slots_with_several_owners": 0})
    for label, name in {
        **MARKERS,
        **{f"U3 probe {k}": v for k, v in PROBES.items()},
    }.items():
        data = load(f"check_owners_{name}.json")
        if data["truth"] == "marker":
            truth = data["marker_swapped_pages"]
            attributed = data["marker_owner_pid_and_address"]
            sha = data["marker_slot_sha256_match"]
        else:
            truth = data["probe_totals"]["truth_swapped"]
            attributed = data["probe_totals"]["attributed"]
            sha = data["probe_totals"]["slot_sha256_match"]
        kinds = data["slots_by_first_owner_kind"]
        row = {
            "truth_swapped": truth,
            "attributed": attributed,
            "attributed_pct": pct(attributed, truth),
            "slot_sha256_match": sha,
            "used_slots": data["used_slots"],
            "unattributed_slots": kinds.get("unattributed", 0),
            "slots_with_several_owners": data["slots_with_several_owners"],
            "slots_seconds": data["slots_seconds"],
        }
        out[label] = row
        for key in totals:
            totals[key] += row[key]
    totals["attributed_pct"] = pct(totals["attributed"], totals["truth_swapped"])
    totals["marker_attributed"] = sum(out[k]["attributed"] for k in MARKERS)
    totals["probe_attributed"] = sum(out[f"U3 probe {k}"]["attributed"] for k in PROBES)
    totals["owned_slots"] = totals["used_slots"] - totals["unattributed_slots"]
    return {"per_image": out, "totals": totals}


def yara():
    data = load("check_yara_D-6.8.json")
    keys = (
        "yarascan_rows",
        "vmayarascan_hits",
        "vmayarascan_hits_on_swapped_pages",
        "found_by_both",
        "only_vmayarascan_on_swapped_pages",
        "only_yarascan_process_hits",
    )
    row = {key: data[key] for key in keys}
    row["vmayarascan_hits_on_resident_pages"] = (
        data["vmayarascan_hits"] - data["vmayarascan_hits_on_swapped_pages"]
    )
    return row


def main():
    summary = {
        "what": "totals of tools/check_shmem.py, check_owners.py and check_yara.py results",
        "u3_shmem": shmem(),
        "u1_owners": owners(),
        "u1_yara_D": yara(),
    }
    with open(sys.argv[1], "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=1)
        handle.write("\n")
    print(
        json.dumps(summary["u3_shmem"]["totals"]),
        json.dumps(summary["u1_owners"]["totals"]),
    )


if __name__ == "__main__":
    main()
