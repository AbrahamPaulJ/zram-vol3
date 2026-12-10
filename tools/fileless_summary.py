# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Condenses the fileless-staging analysis of a sample into a small result file.

Input: ``analysis.json`` written by ``tools/check_fileless.py`` (run by
``tools/check_fileless.sh``) for one sample (stock Volatility 3 and the zram plugins run on the
same image, compared with the fill-time SHA-256 of every staged file and page; the truth folder
ships the one recorded when the sample was made, as ``vol/analysis.json``), plus the guest's ``kernel.txt`` and
``defaults_boot1.txt`` (the distribution's zram setup as booted). Output keeps every number the
README and the paper quote, copied, not recomputed; the per-page lists are left out.

Usage: python3 tools/fileless_summary.py TRUTH_DIR results/fileless_F-fedora44.json [ANALYSIS]
(ANALYSIS defaults to TRUTH_DIR/vol/analysis.json)
"""

import json
import os
import re
import sys

OBJECTS = ("memfd_elf", "shm_deleted_elf", "blob")


def zram_defaults(path):
    """Algorithm, recompression algorithm and backing device of zram0 as booted."""
    out = {}
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    for key, pattern in (
        ("comp_algorithm", r"comp_algorithm: .*\[([\w-]+)\]"),
        ("recomp_algorithm", r"recomp_algorithm: ?(.*)"),
        ("backing_dev", r"backing_dev: (\S+)"),
        ("zram_size", r"zram-size = (.*)"),
    ):
        match = re.search(pattern, text)
        out[key] = match.group(1).strip() if match else None
    return out


def main():
    truth, out = sys.argv[1], sys.argv[2]
    analysis = (
        sys.argv[3]
        if len(sys.argv) > 3
        else os.path.join(truth, "vol", "analysis.json")
    )
    with open(analysis, encoding="utf-8") as handle:
        checks = json.load(handle)["checks"]
    with open(os.path.join(truth, "kernel.txt"), encoding="utf-8") as handle:
        banner = handle.readline().strip()
    ours = checks["3_6_ours_shmemfiles"]
    stock_dump = checks["6_stock_maps_dump"]
    stock_files = checks["3_5_stock_files"]
    blob_stock = checks["5_6_stock_blob_inodepages"]
    objects = {}
    for name in OBJECTS:
        mine = ours[name]
        entry = {
            "size": mine["Size"],
            "pages": mine["Pages"],
            "truth_in_swap": mine["truth_in_swap"],
            "ours_listed": mine["rows"] == 1,
            "ours_recovered": mine["Recovered"],
            "ours_dump_pages_equal_fill_time": mine["dump_pages_equal"],
            "ours_dump_sha256_equal": mine["dump_sha256_equal"],
            "stock_pagecache_files_lists_it": bool(stock_files.get(name)),
        }
        if name in stock_dump:
            entry["stock_maps_dump_pages_equal_fill_time"] = stock_dump[name][
                "exe_pages_equal_fill_time"
            ]
            entry["stock_maps_dump_sha256_equal"] = stock_dump[name][
                "rebuilt_file_sha256_equal"
            ]
        else:
            dumped = [v for k, v in blob_stock.items() if k.endswith(".dmp")]
            entry["stock_inodepages_pages_equal_fill_time"] = sum(
                d["pages_equal"] for d in dumped
            )
            entry["stock_inodepages_sha256_equal"] = any(
                d["sha256_equal"] for d in dumped
            )
        objects[name] = entry
    buffers = checks["8_yara_buffers"]
    pids = {"memfd_elf": "2483", "shm_deleted_elf": "2513"}
    yara = {}
    for name, pid in pids.items():
        yara[name] = {
            "buffer_pages_swapped": buffers[name]["truth_buffer"]["swapped"],
            "stock_vmayarascan_hits": buffers["s_vmayara"].get(pid, {}),
            "vmayarascan_with_layer_hits": buffers["o_vmayara"].get(pid, {}),
        }
    summary = {
        "sample": os.path.basename(os.path.normpath(truth)),
        "kernel": banner,
        "zram_defaults": zram_defaults(os.path.join(truth, "defaults_boot1.txt")),
        "devices": checks["fedora"]["devices"],
        "objects": objects,
        "pages_staged": sum(o["pages"] for o in objects.values()),
        "pages_ours_equal_fill_time": sum(
            o["ours_dump_pages_equal_fill_time"] for o in objects.values()
        ),
        "pages_stock_equal_fill_time": sum(
            o.get("stock_maps_dump_pages_equal_fill_time", 0)
            + o.get("stock_inodepages_pages_equal_fill_time", 0)
            for o in objects.values()
        ),
        "yara_buffers": yara,
        "yara_shmem_files": {
            name: {
                "hits": entry["hits"],
                "pages_hit": len(entry["pages_hit"]),
                "truth_yara_pages_in_swap": len(entry["truth_yara_pages_in_swap"]),
                "cgroups": entry["cgroups"],
            }
            for name, entry in checks["9_yara_shmem"].items()
        },
        "slots": checks["10_slots"],
    }
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=1, sort_keys=True)
        handle.write("\n")
    print(
        json.dumps(
            {
                k: summary[k]
                for k in (
                    "pages_staged",
                    "pages_ours_equal_fill_time",
                    "pages_stock_equal_fill_time",
                )
            }
        )
    )


if __name__ == "__main__":
    main()
