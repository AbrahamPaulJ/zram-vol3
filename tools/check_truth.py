# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Checks every marker page of a sample against the ground truth recorded inside the guest.

The truth file (vm/07_marker.py + vm/07_pagemap.py) holds, per page of the marker process: the
virtual address, the kind, the SHA-256 taken at fill time, and the pagemap state (present /
swapped, swap type and offset). This tool reads each page through the process layer that
Volatility builds for the marker PID (a ``ZramIntel32e`` or ``LinuxZramIntel32e`` when the automagic installed it)
and compares:

* swap entry decoded from the PTE == pagemap (type, offset) for swapped pages;
* SHA-256 of the 4 KiB read == fill-time SHA-256, for swapped and present pages.

Usage::

    python3 tools/check_truth.py IMAGE SYMBOL_DIR TRUTH.json [--manual] [--json OUT]

``--manual`` disables the automagic and installs the layers by calling ``automagic.install``
directly (isolates the automagic from the decoding).
"""

import argparse
import collections
import hashlib
import json
import logging
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.abspath(os.path.join(HERE, "..", "plugins"))


def setup_paths(symbol_dir: str) -> None:
    import volatility3.plugins
    import volatility3.symbols
    from volatility3.framework import constants

    constants.PLUGINS_PATH.insert(0, PLUGIN_DIR)
    volatility3.plugins.__path__ = constants.PLUGINS_PATH
    volatility3.symbols.__path__ = [
        os.path.abspath(symbol_dir)
    ] + constants.SYMBOL_BASEPATHS


def build(image: str, manual: bool):
    """Runs automagic for linux.pslist.PsList; returns (context, kernel module name)."""
    import volatility3.plugins
    from volatility3 import framework
    from volatility3.framework import automagic, contexts, plugins
    from volatility3.framework.layers import physical  # noqa: F401
    from volatility3.plugins.linux import pslist

    framework.require_interface_version(2, 0, 0)
    framework.import_files(volatility3.plugins, True)
    context = contexts.Context()
    context.config["automagic.LayerStacker.single_location"] = (
        "file://" + os.path.abspath(image)
    )
    if manual:
        context.config["automagic.LinuxZramSwap.zram_disable"] = True
    chosen = automagic.choose_automagic(automagic.available(context), pslist.PsList)
    plugin = plugins.construct_plugin(
        context, chosen, pslist.PsList, "plugins.PsList", None, None
    )
    return context, plugin.config["kernel"]


def evidence(proc_layer, device, vaddr, page, slot):
    """Raw values for one swapped page: PTE, table entry, handle, obj, stored bytes."""
    import base64

    _, pte = proc_layer.classify(vaddr)
    item = {
        "kind": page["kind"],
        "sha256": page["sha256"],
        "pte": hex(pte),
        "swap_type": page["swap_type"],
        "swap_offset": page["swap_offset"],
        "flags": hex(slot.flags),
        "state": slot.state,
        "algorithm": slot.algorithm,
    }
    if slot.state == "same-filled":
        item["element"] = hex(slot.element)
    else:
        stored = device.pool.read(slot.handle, slot.size)
        item.update(
            {
                "handle": hex(slot.handle),
                "obj": hex(stored.obj),
                "encoding": stored.encoding,
                "pfn": hex(stored.pfn),
                "index": stored.index,
                "class_size": stored.class_size,
                "offset": stored.offset,
                "spans": stored.next_pfn is not None,
                "stored_b64": base64.b64encode(stored.data).decode(),
            }
        )
    return item


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("image")
    parser.add_argument("symbols")
    parser.add_argument("truth")
    parser.add_argument("--manual", action="store_true")
    parser.add_argument("--json", default=None)
    parser.add_argument(
        "--fixture",
        default=None,
        help="write raw evidence for a few pages per kind (unit tests)",
    )
    parser.add_argument("-v", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO if args.v else logging.WARNING)

    setup_paths(args.symbols)
    with open(args.truth) as handle:
        truth = json.load(handle)

    started = time.perf_counter()
    context, kernel_name = build(args.image, args.manual)
    setup_seconds = time.perf_counter() - started

    from volatility3.plugins.linux import pslist
    from volatility3.plugins.zram_support import automagic as zram_automagic
    from volatility3.plugins.zram_support import layers as zram_layers

    kernel = context.modules[kernel_name]
    if args.manual:
        installed = zram_automagic.install(
            context, kernel.layer_name, kernel.symbol_table_name, kernel.offset
        )
        print(f"manual install: swap types {installed}")
    kernel_layer = context.layers[kernel.layer_name]
    print(f"kernel layer {kernel.layer_name}: {type(kernel_layer).__name__}")

    tasks = list(
        pslist.PsList.list_tasks(
            context,
            kernel_name,
            filter_func=pslist.PsList.create_pid_filter([truth["pid"]]),
        )
    )
    if not tasks:
        sys.exit(f"PID {truth['pid']} not found")
    proc_layer = context.layers[tasks[0].add_process_layer()]
    print(f"process layer {proc_layer.name}: {type(proc_layer).__name__}")
    if not isinstance(proc_layer, zram_layers.ZramSwapMixin):
        sys.exit("process layer has no zram support: zram layers were not installed")

    fixture = []
    encodings = collections.Counter()
    # Object index 0 is the same word under V1 and V2 ((pfn << 23 | 0) << 1 == pfn << 24), so only
    # objects with index > 0 tell the encodings apart (every huge object has index 0).
    encodings_discriminating = collections.Counter()
    in_swap_cache = collections.Counter()
    by_device = collections.defaultdict(collections.Counter)
    spanning = collections.Counter()
    per_kind = collections.Counter()
    results = collections.defaultdict(collections.Counter)
    slot_states = collections.Counter()
    failures = []
    swapped_seconds = 0.0
    swapped_reads = 0
    for page in truth["pages"]:
        vaddr = int(page["vaddr"], 16)
        kind = page["kind"]
        state = page["state"]
        key = f"{kind}/{state}"
        results[key]["total"] += 1
        # The timed read comes first, so nothing below has warmed a cache for this page.
        t0 = time.perf_counter()
        try:
            data = proc_layer.read(vaddr, 4096)
        except Exception as excp:
            results[key]["read error"] += 1
            failures.append((page["i"], kind, f"{type(excp).__name__}: {excp}"))
            continue
        finally:
            if state == "swapped":
                swapped_seconds += time.perf_counter() - t0
                swapped_reads += 1
        if state == "swapped":
            entry = proc_layer.swap_entry(vaddr)
            expected = (page["swap_type"], page["swap_offset"])
            if entry != expected:
                results[key]["entry mismatch"] += 1
                failures.append((page["i"], kind, f"entry {entry} != {expected}"))
                continue
            swap_layer = context.layers[proc_layer.swap_layer_for(entry[0])]
            slot = swap_layer.device.slot(entry[1])
            slot_states[(kind, slot.state)] += 1
            device_key = f"type {entry[0]} ({swap_layer.device.algorithms[0]})"
            if swap_layer.swap_cache_pfn(entry[1]) is not None:
                in_swap_cache[kind] += 1
            if slot.state in ("compressed", "huge"):
                stored = swap_layer.device.pool.read(slot.handle, slot.size)
                encodings[stored.encoding] += 1
                if stored.index > 0:
                    encodings_discriminating[stored.encoding] += 1
                if stored.next_pfn is not None:
                    spanning[kind] += 1
            if args.fixture and per_kind[kind] < 3:
                per_kind[kind] += 1
                fixture.append(
                    evidence(proc_layer, swap_layer.device, vaddr, page, slot)
                )
        if state == "swapped":
            by_device[device_key]["total"] += 1
        if hashlib.sha256(data).hexdigest() == page["sha256"]:
            results[key]["verified"] += 1
            if state == "swapped":
                by_device[device_key]["verified"] += 1
        else:
            results[key]["hash mismatch"] += 1
            failures.append((page["i"], kind, "sha256 mismatch"))

    print(f"setup (automagic, symbols): {setup_seconds:.1f} s")
    print(f"{'kind/state':18s} {'total':>6s} {'verified':>8s} {'other'}")
    total = verified = 0
    for key in sorted(results):
        counter = results[key]
        other = {k: v for k, v in counter.items() if k not in ("total", "verified")}
        total += counter["total"]
        verified += counter["verified"]
        print(f"{key:18s} {counter['total']:6d} {counter['verified']:8d} {other or ''}")
    print(f"all pages: {verified}/{total} verified")
    print("zram slot state per kind:", dict(slot_states))
    print("zsmalloc obj encodings matched:", dict(encodings))
    print("  of them with object index > 0:", dict(encodings_discriminating))
    print("objects spanning two pages, per kind:", dict(spanning))
    print("swapped pages found in the swap cache, per kind:", dict(in_swap_cache))
    for device_key in sorted(by_device):
        counter = by_device[device_key]
        print(
            f"swapped pages on {device_key}: {counter['verified']}/{counter['total']} verified"
        )
    if swapped_reads:
        print(
            f"swapped page reads: {swapped_reads} in {swapped_seconds:.1f} s = "
            f"{swapped_reads / swapped_seconds:.0f} pages/s (includes the page walk)"
        )
    for failure in failures[:20]:
        print("FAIL", failure)
    if args.fixture:
        with open(args.fixture, "w") as handle:
            json.dump(
                {"source": os.path.basename(args.image), "pages": fixture},
                handle,
                indent=1,
            )
    if args.json:
        with open(args.json, "w") as handle:
            json.dump(
                {
                    "image": os.path.basename(args.image),
                    "pid": truth["pid"],
                    "pages_total": total,
                    "pages_verified": verified,
                    "swapped_total": sum(c["total"] for c in by_device.values()),
                    "swapped_verified": sum(c["verified"] for c in by_device.values()),
                    "zsmalloc_objects": sum(encodings.values()),
                    "spanning_objects": sum(spanning.values()),
                    "swap_cache_hits": sum(in_swap_cache.values()),
                    "setup_seconds": round(setup_seconds, 1),
                    "swapped_read_seconds": round(swapped_seconds, 1),
                    "kernel_layer_class": type(kernel_layer).__name__,
                    "process_layer_class": type(proc_layer).__name__,
                    "results": {k: dict(v) for k, v in results.items()},
                    "slot_states": {
                        f"{k[0]}/{k[1]}": v for k, v in slot_states.items()
                    },
                    "encodings": dict(encodings),
                    "encodings_index_above_0": dict(encodings_discriminating),
                    "spanning": dict(spanning),
                    "in_swap_cache": dict(in_swap_cache),
                    "by_device": {k: dict(v) for k, v in by_device.items()},
                    "failures": failures,
                    "swapped_pages_per_second": round(swapped_reads / swapped_seconds)
                    if swapped_seconds
                    else None,
                },
                handle,
                indent=1,
            )


if __name__ == "__main__":
    main()
