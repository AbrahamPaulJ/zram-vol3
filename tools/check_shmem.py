# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Checks linux.zram.ShmemFiles / ShmemPages against a U3 probe image's ground truth.

The probe (vm/17_u3_guest.py) filled memfds, a ``/dev/shm`` file and tmpfs files with known
content and recorded the SHA-256 of every 4 KiB page at fill time (``probe.json``); after
``memory.reclaim`` the guest recorded per page whether it was resident (``mincore`` of a fresh
mapping, ``truth.json``). This tool runs, through the ``vol`` command line:

1. ``linux.zram.ShmemFiles --dump`` (``-r json``): finds every probe object by path
   (``/dev/shm/...``, ``/mnt/...``) or memfd name, hashes each 4 KiB page of the dumped file
   (the last page zero-padded) against the fill-time hash, and checks the file's SHA-256 column;
2. ``linux.zram.ShmemPages`` (``-r json``): per page, resident vs swapped equals the
   guest's ``mincore``, and each swapped page's own SHA-256 equals the fill-time hash;
3. stock ``linux.pagecache.Files`` and ``linux.pagecache.InodePages --dump`` without the zram
   plugins (the "before"), once with ``--find PATH`` (files a mount table shows) and once with
   ``--inode`` set to the address ShmemFiles found (so memfds are tried too): how many probe
   pages stock Volatility recovers, and how many of those were swapped.

Usage::

    python3 tools/check_shmem.py IMAGE SYMBOL_DIR TRUTH_DIR --cache-path DIR --json OUT
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_DIR = os.path.abspath(os.path.join(HERE, "..", "plugins"))
PAGE = 4096


def run_vol(args, vol, cache, symbols, image, plugins=True, outdir=None):
    command = [
        vol,
        "-q",
        "-r",
        "json",
        "--cache-path",
        cache,
        "-s",
        symbols,
        "-f",
        image,
    ]
    if plugins:
        command += ["-p", PLUGIN_DIR]
    if outdir:
        command += ["-o", outdir]
    started = time.perf_counter()
    done = subprocess.run(command + args, capture_output=True, text=True)
    seconds = round(time.perf_counter() - started, 1)
    rows = []
    if done.stdout.strip():
        try:
            rows = json.loads(done.stdout)
        except json.JSONDecodeError:
            rows = []
    return rows, seconds, done.returncode, done.stderr[-2000:]


def probe_path(obj):
    """The path ShmemFiles prints for a probe object."""
    if obj.get("path"):
        return obj["path"]
    link = obj["fd_link"]
    return link[: -len(" (deleted)")] if link.endswith(" (deleted)") else link


def page_hashes(data: bytes, npages: int):
    out = []
    for i in range(npages):
        chunk = data[i * PAGE : (i + 1) * PAGE]
        out.append(hashlib.sha256(chunk.ljust(PAGE, b"\0")).hexdigest())
    return out


def stock_dump(selector, common, obj):
    """Stock ``linux.pagecache.InodePages SELECTOR --dump`` (no zram plugins): (rows, first
    error line, indices of pages whose dumped content equals the fill-time hash)."""
    stock_out = tempfile.mkdtemp(prefix="check_shmem_stock.")
    rows, _, _, err = run_vol(
        ["linux.pagecache.InodePages"] + selector + ["--dump"],
        *common,
        plugins=False,
        outdir=stock_out,
    )
    error = next(
        (line for line in err.splitlines() if "ERROR" in line or "corrupt" in line),
        None,
    )
    matches = set()
    for dumped in os.listdir(stock_out):
        with open(os.path.join(stock_out, dumped), "rb") as handle:
            data = handle.read()
        hashes = page_hashes(data, obj["npages"])
        matches |= {i for i, (g, w) in enumerate(zip(hashes, obj["sha256"])) if g == w}
    shutil.rmtree(stock_out, ignore_errors=True)
    return len(rows), error, sorted(matches)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("image")
    parser.add_argument("symbols")
    parser.add_argument("truth_dir")
    parser.add_argument(
        "--vol",
        # the vol next to this interpreter (an unactivated venv, Windows too), then PATH
        default=shutil.which("vol", path=os.path.dirname(sys.executable))
        or shutil.which("vol")
        or os.path.expanduser("~/.local/bin/vol"),
    )
    parser.add_argument("--cache-path", required=True)
    parser.add_argument("--json", default=None)
    parser.add_argument(
        "--no-stock", action="store_true", help="skip the stock pagecache runs"
    )
    args = parser.parse_args()

    with open(os.path.join(args.truth_dir, "probe.json")) as handle:
        probe = json.load(handle)
    with open(os.path.join(args.truth_dir, "truth.json")) as handle:
        truth = {o["object"]: o for o in json.load(handle)["objects"]}
    common = (args.vol, args.cache_path, args.symbols, args.image)
    outdir = tempfile.mkdtemp(prefix="check_shmem.")
    result = {"image": os.path.basename(args.image), "pid": probe["pid"], "objects": {}}

    rows, seconds, code, err = run_vol(
        ["linux.zram.ShmemFiles", "--dump"], *common, outdir=outdir
    )
    result["shmemfiles_seconds"] = seconds
    if code:
        print(err, file=sys.stderr)
    by_path = {}
    for row in rows:
        by_path.setdefault(row["Path"], []).append(row)
    result["shmemfiles_rows"] = len(rows)

    page_rows, page_seconds, code, err = run_vol(["linux.zram.ShmemPages"], *common)
    result["shmempages_seconds"] = page_seconds
    if code:
        print(err, file=sys.stderr)
    pages_by_path = {}
    for row in page_rows:
        pages_by_path.setdefault(row["Path"], {})[row["Page index"]] = row

    totals = {
        "pages": 0,
        "dump_match": 0,
        "swapped_truth": 0,
        "swapped_match": 0,
        "state_match": 0,
    }
    for obj in probe["objects"]:
        name = obj["object"]
        path = probe_path(obj)
        found = by_path.get(path, [])
        info = {"path": path, "npages": obj["npages"], "rows": len(found)}
        totals["pages"] += obj["npages"]
        mincore = truth[name]["mincore"]
        info["truth_resident"] = sum(1 for m in mincore if m)
        info["truth_swapped"] = obj["npages"] - info["truth_resident"]
        totals["swapped_truth"] += info["truth_swapped"]
        if len(found) != 1:
            info["error"] = f"{len(found)} ShmemFiles rows for {path}"
            result["objects"][name] = info
            continue
        row = found[0]
        for column in (
            "Kind",
            "Inode number",
            "Size",
            "Resident",
            "Swapped",
            "Recovered",
            "In swap cache",
            "Unreadable",
            "Holes",
            "On shmem_swaplist",
        ):
            info[column] = row[column]
        # One PID on the file's row, one child row per further holder (ShmemFiles 2.0.0).
        holders = [row["Holder PID"]] + [
            c["Holder PID"] for c in row.get("__children", [])
        ]
        info["Holder PIDs"] = (
            ",".join(str(pid) for pid in holders if pid is not None) or None
        )
        with open(os.path.join(outdir, row["File output"]), "rb") as handle:
            data = handle.read()
        hashes = page_hashes(data, obj["npages"])
        match = sum(1 for got, want in zip(hashes, obj["sha256"]) if got == want)
        info["dump_pages_match"] = match
        info["dump_size_ok"] = len(data) == obj["size"]
        info["file_sha256_column_ok"] = (
            row["SHA-256"] == hashlib.sha256(data).hexdigest()
        )
        info["first_mismatch"] = next(
            (i for i, (g, w) in enumerate(zip(hashes, obj["sha256"])) if g != w), None
        )
        totals["dump_match"] += match
        per_page = pages_by_path.get(path, {})
        state_ok = swapped_ok = 0
        orders = {}
        for i in range(obj["npages"]):
            page = per_page.get(i)
            if page is None:
                continue
            swapped = page["Swap type"] is not None
            orders[f"{'value' if swapped else 'folio'}:{page['Entry order']}"] = (
                orders.get(
                    f"{'value' if swapped else 'folio'}:{page['Entry order']}", 0
                )
                + 1
            )
            if swapped == (not mincore[i]):
                state_ok += 1
            if swapped and page["SHA-256"] == obj["sha256"][i]:
                swapped_ok += 1
        info["pages_state_match_mincore"] = state_ok
        info["swapped_pages_hash_match"] = swapped_ok
        info["entry_orders_pages"] = orders
        totals["state_match"] += state_ok
        totals["swapped_match"] += swapped_ok
        result["objects"][name] = info
    result["totals"] = totals

    if not args.no_stock:
        stock = {}
        files, seconds, _, _ = run_vol(
            ["linux.pagecache.Files"], *common, plugins=False
        )
        listed = {}
        for row in files:
            path = row.get("FilePath") or row.get("File Path") or row.get("Path")
            if path and "u3probe" in str(path):
                listed[path] = row
        stock["files_seconds"] = seconds
        for obj in probe["objects"]:
            path = probe_path(obj)
            mincore = truth[obj["object"]]["mincore"]
            entry = {"listed_by_Files": path in listed}
            if path in listed:
                row = listed[path]
                entry["cached_pages_column"] = row.get(
                    "Cached Pages", row.get("CachedPages")
                )
            if obj.get("path"):
                found, err, matches = stock_dump(["--find", path], common, obj)
                entry["find_rows"] = found
                entry["find_error"] = err
                entry["pages_hash_match_by_path"] = len(matches)
            else:
                entry["pages_hash_match_by_path"] = 0
                entry["note"] = (
                    "memfd: on shm_mnt, so linux.pagecache.Files never lists it"
                )
            ours = by_path.get(path, [])
            if len(ours) == 1:
                # Stock InodePages given the inode address that ShmemFiles found.
                found, err, matches = stock_dump(
                    ["--inode", str(ours[0]["Inode"])], common, obj
                )
                entry["given_inode_rows"] = found
                entry["given_inode_error"] = err
                entry["pages_hash_match_given_inode"] = len(matches)
                entry["swapped_pages_hash_match_given_inode"] = sum(
                    1 for i in matches if not mincore[i]
                )
            stock[obj["object"]] = entry
        for key in (
            "pages_hash_match_by_path",
            "pages_hash_match_given_inode",
            "swapped_pages_hash_match_given_inode",
        ):
            stock[key + "_total"] = sum(
                v.get(key, 0) for v in stock.values() if isinstance(v, dict)
            )
        result["stock_pagecache"] = stock

    shutil.rmtree(outdir, ignore_errors=True)
    print(json.dumps(result["totals"]))
    for name, info in result["objects"].items():
        print(
            f"{name:10s} {info.get('path')}: dump {info.get('dump_pages_match')}/{info['npages']}, "
            f"swapped {info.get('swapped_pages_hash_match')}/{info['truth_swapped']} hash, "
            f"state=mincore {info.get('pages_state_match_mincore')}/{info['npages']}, "
            f"orders {info.get('entry_orders_pages')} {info.get('error', '')}"
        )
    if "stock_pagecache" in result:
        print(
            "stock pagecache pages recovered: by path",
            result["stock_pagecache"]["pages_hash_match_by_path_total"],
            "given the inode address",
            result["stock_pagecache"]["pages_hash_match_given_inode_total"],
            "of them swapped",
            result["stock_pagecache"]["swapped_pages_hash_match_given_inode_total"],
        )
    if args.json:
        with open(args.json, "w") as handle:
            json.dump(result, handle, indent=1)


if __name__ == "__main__":
    main()
