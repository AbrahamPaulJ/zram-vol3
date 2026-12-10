# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Explains every row ``linux.bash.Bash`` prints for one process, with the zram layer in place.

The stock plugin finds ``#`` bytes in the heap, then any 8-byte value pointing at one of them, and
keeps the candidate ``hist_entry`` (``line`` pointer 8 bytes before) when the timestamp string is
``#`` plus 9 or more digits. This tool repeats that search and, for each kept row, prints where the
structure, its ``line`` string and its timestamp string are (page state: resident or swapped, and
the zram slot), plus the bytes around any row whose command is not in the ground truth.

It also checks the layer against the guest's own record for that process, so a wrong page cannot
hide behind a plausible row:

* every swapped page of the process: swap entry decoded from the PTE == pagemap (type, offset);
* every planted string the guest found in ``/proc/PID/mem`` after the dump: the same bytes at the
  same virtual address through the layer.

Usage::

    python3 tools/bash_rows.py IMAGE SYMBOL_DIR TRUTH_DIR PID [--json OUT]

``TRUTH_DIR`` holds ``procs.json``, ``strings_found.json`` and ``commands_typed.txt`` (sample D).
"""

import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check_truth  # noqa: E402


def page_state(layer, address):
    kind, entry = layer.classify(address)
    if kind == "swap":
        swap_type, offset = layer.swap_entry(address)
        return f"swapped (type {swap_type}, slot {offset})"
    return kind


def hexdump(data, base):
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:#014x}  {chunk.hex(' '):47s}  {text}")
    return lines


def read_c_string(layer, address, limit=256):
    data = layer.read(address, limit, pad=True)
    end = data.find(b"\0")
    return data[: end if end >= 0 else limit]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("image")
    parser.add_argument("symbols")
    parser.add_argument("truth_dir")
    parser.add_argument("pid", type=int)
    parser.add_argument("--json", default=None)
    args = parser.parse_args()

    check_truth.setup_paths(args.symbols)
    context, kernel_name = check_truth.build(args.image, False)

    from volatility3.framework.layers import scanners
    from volatility3.plugins.linux import pslist

    tasks = list(
        pslist.PsList.list_tasks(
            context,
            kernel_name,
            filter_func=pslist.PsList.create_pid_filter([args.pid]),
        )
    )
    if not tasks:
        sys.exit(f"PID {args.pid} not found")
    task = tasks[0]
    layer = context.layers[task.add_process_layer()]
    print(f"process layer {layer.name}: {type(layer).__name__}")
    report = {"pid": args.pid}

    # 1. Swap entries of every swapped page against the guest's pagemap.
    with open(os.path.join(args.truth_dir, "procs.json")) as handle:
        procs = json.load(handle)["processes"]
    proc = next(p for p in procs.values() if p["pid"] == args.pid)
    checked = matched = 0
    for vma in proc["vmas"]:
        for vaddr, swap_type, offset in vma["swapped_pages"]:
            checked += 1
            matched += layer.swap_entry(int(vaddr, 16)) == (swap_type, offset)
    print(
        f"swapped pages: swap entry from the PTE equals pagemap for {matched} / {checked}"
    )
    report["swap_entries"] = {"checked": checked, "matched": matched}

    # 2. Planted strings at the addresses the guest found them.
    with open(os.path.join(args.truth_dir, "strings_found.json")) as handle:
        found = json.load(handle)
    wanted = found["strings"]
    hits = found["processes"]
    hits = next(h for h in hits.values() if h["pid"] == args.pid)["hits"]
    checked = matched = 0
    for key, places in hits.items():
        expected = wanted[key].encode()
        for place in places:
            checked += 1
            matched += (
                layer.read(int(place["vaddr"], 16), len(expected), pad=True) == expected
            )
    print(
        f"planted strings: same bytes at the guest's address for {matched} / {checked}"
    )
    report["strings"] = {"checked": checked, "matched": matched}

    # 3. The bash plugin's search, row by row.
    with open(os.path.join(args.truth_dir, "commands_typed.txt")) as handle:
        typed = [
            line.rstrip("\n").split("\t", 1)[-1] for line in handle if line.strip()
        ]
    sections = list(task.get_process_memory_sections(heap_only=True))
    hashes = [
        addr
        for addr in layer.scan(context, scanners.BytesScanner(b"#"), sections=sections)
    ]
    needles = [struct.pack("<Q", addr) for addr in hashes]
    rows = []
    for address, _ in layer.scan(
        context, scanners.MultiStringScanner(needles), sections=sections
    ):
        entry = address - 8
        line_ptr, ts_ptr = struct.unpack("<QQ", layer.read(entry, 16, pad=True))
        try:
            line = read_c_string(layer, line_ptr)
            stamp = read_c_string(layer, ts_ptr)
        except Exception:
            continue
        if (
            not line
            or len(stamp) < 10
            or not stamp.startswith(b"#")
            or not stamp[1:].isdigit()
        ):
            continue
        text = line.decode("utf-8", "replace")
        row = {
            "hist_entry": hex(entry),
            "hist_entry_page": page_state(layer, entry),
            "line_ptr": hex(line_ptr),
            "line_page": page_state(layer, line_ptr),
            "line": text,
            "timestamp_ptr": hex(ts_ptr),
            "timestamp": stamp.decode(),
            "typed": any(text == t or t.endswith(text) for t in typed),
        }
        rows.append(row)
    rows.sort(key=lambda r: (r["timestamp"], r["hist_entry"]))
    for row in rows:
        mark = "" if row["typed"] else "   <-- not a typed command"
        print(
            f"{row['timestamp']} {row['hist_entry']} [{row['hist_entry_page']}] line "
            f"{row['line_ptr']} [{row['line_page']}] {row['line']!r}{mark}"
        )
    for row in rows:
        if row["typed"]:
            continue
        same_ts = [
            r["hist_entry"]
            for r in rows
            if r is not row and r["timestamp"] == row["timestamp"]
        ]
        print(
            f"\nrow {row['line']!r}: other rows with timestamp {row['timestamp']}: {same_ts}"
        )
        print("bytes around the hist_entry (line, timestamp, data):")
        entry = int(row["hist_entry"], 16)
        for text in hexdump(layer.read(entry - 32, 80, pad=True), entry - 32):
            print("  " + text)
        print("bytes around the line string:")
        line_ptr = int(row["line_ptr"], 16)
        start = line_ptr - 96
        dump = layer.read(start, 160, pad=True)
        for text in hexdump(dump, start):
            print("  " + text)
        row["context_before"] = dump[:96].decode("latin-1")
    report["rows"] = rows
    if args.json:
        with open(args.json, "w") as handle:
            json.dump(report, handle, indent=1)


if __name__ == "__main__":
    main()
