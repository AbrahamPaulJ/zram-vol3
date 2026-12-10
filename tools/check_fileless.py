# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Scores the fileless-staging sample (F) against the ground truth recorded in the guest.

Inputs: the truth folder of the sample (``fileless/state.json``: SHA-256 of each staged file and
of every page at fill time; ``fileless/truth.json``: which pages were in swap, per ``mincore`` and
pagemap; ``fileless/elf_yara_pages.json``; ``pids_fileless.txt``; ``strings_found.json``) and the
JSON outputs ``tools/check_fileless.sh`` wrote to VOL_DIR (stock Volatility 3, ``s_*``, and the
zram plugins, ``o_*``). Checks, one key each in ``VOL_DIR/analysis.json``:

1. stock ``pslist`` sees both payload processes; 2. stock ``proc.Maps`` names their mappings;
3 to 5. stock ``pagecache.Files`` and ``InodePages --dump`` on the staged files; 6. stock
``proc.Maps --dump``: pages equal to fill time; 3 to 6 (ours): ``linux.zram.ShmemFiles --dump``
lists and rebuilds every staged file (per page SHA-256); 7. ``ShmemPages`` sources against the
guest's ``mincore``; 8. YARA on the payloads' buffers (``linux.zram.YaraScan``, stock and
layered ``VmaYaraScan``); 9. YARA hits inside the staged files; 10. the owner and cgroup of every
staged zram slot (``linux.zram.Slots``).

Usage::

    python3 tools/check_fileless.py TRUTH_DIR VOL_DIR
"""

import collections
import hashlib
import json
import os
import sys

PAGE = 4096
OBJECTS = ("memfd_elf", "shm_deleted_elf", "blob")
CGROUP = "/system.slice/zfl-stager.service"


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def flat(rows):
    for row in rows:
        children = row.pop("__children", [])
        yield row
        yield from flat(children)


def page_hashes(data, npages):
    return [
        hashlib.sha256(data[i * PAGE : (i + 1) * PAGE].ljust(PAGE, b"\0")).hexdigest()
        for i in range(npages)
    ]


def read(path):
    with open(path, "rb") as handle:
        return handle.read()


def analyse(truth_dir, vol_dir):
    def vol(name):
        return list(flat(load(os.path.join(vol_dir, name + ".json"))))

    fileless = os.path.join(truth_dir, "fileless")
    state = load(os.path.join(fileless, "state.json"))
    truth = load(os.path.join(fileless, "truth.json"))
    elf_yara = load(os.path.join(fileless, "elf_yara_pages.json"))
    staged = {o["object"]: o for o in state["objects"]}
    true = {o["object"]: o for o in truth["objects"]}
    pid_a, pid_b = state["pids"]["payload_a"], state["pids"]["payload_b"]
    stager = state["pids"]["stager"]
    pid_of = {"memfd_elf": pid_a, "shm_deleted_elf": pid_b}
    elf_yara_pages = sorted({int(p) for v in elf_yara.values() for p in v["pages"]})
    our_path = {
        "memfd_elf": "/memfd:zfl-tgt",
        "shm_deleted_elf": "/dev/shm/zfl-b",
        "blob": staged["blob"]["path"],
    }
    res = {
        "pids": {"payload_a": pid_a, "payload_b": pid_b, "stager": stager},
        "checks": {},
    }
    checks = res["checks"]

    # 1 processes
    ps = vol("s_pslist")
    checks["1_pslist"] = {
        str(p): [r["COMM"] for r in ps if r["PID"] == p] for p in (pid_a, pid_b, stager)
    }

    # 2 Maps names the exe mapping
    maps = vol("s_maps")
    checks["2_maps_names"] = {
        str(p): sorted(
            {
                r["File Path"]
                for r in maps
                if r["PID"] == p and r["File Path"] and "zfl" in r["File Path"]
            }
        )
        for p in (pid_a, pid_b)
    }

    # 3/4/5 stock pagecache.Files
    files = vol("s_files")
    stock_listed = {}
    for name in OBJECTS:
        want = our_path[name]
        rows = [
            r
            for r in files
            if r["FilePath"] == want
            or (name == "memfd_elf" and "zfl-tgt" in str(r["FilePath"]))
        ]
        stock_listed[name] = [
            {
                k: r[k]
                for k in (
                    "FilePath",
                    "InodeNum",
                    "InodePages",
                    "CachedPages",
                    "InodeSize",
                )
            }
            for r in rows
        ]
    checks["3_5_stock_files"] = stock_listed

    # stock InodePages --find blob --dump
    blob = staged["blob"]
    out_dir = os.path.join(vol_dir, "out_s_blob")
    names = sorted(os.listdir(out_dir))
    stock_blob = {"rows": len(vol("s_blob_inode")), "files": names}
    for f in names:
        data = read(os.path.join(out_dir, f))
        hashes = page_hashes(data, blob["npages"])
        stock_blob[f] = {
            "bytes": len(data),
            "sha256_equal": hashlib.sha256(data).hexdigest() == blob["sha256"],
            "pages_equal": sum(a == b for a, b in zip(hashes, blob["page_sha256"])),
            "nonzero_pages": sum(
                any(data[i * PAGE : (i + 1) * PAGE]) for i in range(blob["npages"])
            ),
        }
    checks["5_6_stock_blob_inodepages"] = stock_blob

    # 6 stock Maps --dump of the exe VMAs and of the buffer
    mdump = vol("s_maps_dump")
    stock_maps = {}
    for name, pid in pid_of.items():
        o = staged[name]
        heap = o["payload"]["heap"]
        hbase = int(heap["base"], 16)
        exe_equal = exe_pages = buf_equal = 0
        rebuilt = bytearray(o["npages"] * PAGE)
        for r in mdump:
            if (
                r["PID"] != pid
                or not r["File output"]
                or r["File output"] == "Disabled"
            ):
                continue
            path = os.path.join(vol_dir, "out_s_maps", r["File output"])
            if not os.path.exists(path):
                continue
            data = read(path)
            n = (r["End"] - r["Start"]) // PAGE
            if r["File Path"] and "zfl" in r["File Path"]:
                first = r["PgOff"] // PAGE
                for j in range(n):
                    idx = first + j
                    if idx < o["npages"]:
                        exe_pages += 1
                        chunk = data[j * PAGE : (j + 1) * PAGE].ljust(PAGE, b"\0")
                        rebuilt[idx * PAGE : (idx + 1) * PAGE] = chunk
                        if hashlib.sha256(chunk).hexdigest() == o["page_sha256"][idx]:
                            exe_equal += 1
            if r["Start"] <= hbase < r["End"]:
                off = (hbase - r["Start"]) // PAGE
                for i in range(heap["npages"]):
                    chunk = data[(off + i) * PAGE : (off + i + 1) * PAGE]
                    if hashlib.sha256(chunk).hexdigest() == heap["sha256"][i]:
                        buf_equal += 1
        stock_maps[name] = {
            "exe_vma_pages_dumped": exe_pages,
            "exe_pages_equal_fill_time": exe_equal,
            "rebuilt_file_sha256_equal": hashlib.sha256(
                bytes(rebuilt[: o["size"]])
            ).hexdigest()
            == o["sha256"],
            "buffer_pages_equal_fill_time": buf_equal,
            "buffer_npages": heap["npages"],
        }
    checks["6_stock_maps_dump"] = stock_maps

    # 3/4/5/6 ours: ShmemFiles (all, and --pid A / --pid B)
    ours_all = vol("o_shmemfiles")
    ours = {}
    for name in OBJECTS:
        o = staged[name]
        rows = [r for r in ours_all if r["Path"] == our_path[name]]
        ent = {"rows": len(rows)}
        if len(rows) == 1:
            r = rows[0]
            ent.update(
                {
                    k: r[k]
                    for k in (
                        "Kind",
                        "Unlinked",
                        "Size",
                        "Pages",
                        "Resident",
                        "Swapped",
                        "Recovered",
                        "In swap cache",
                        "Unreadable",
                        "Holes",
                        "On shmem_swaplist",
                    )
                }
            )
            ent["Holder PIDs"] = sorted(
                x["Holder PID"]
                for x in ours_all
                if x["Inode"] == r["Inode"] and x["Holder PID"] is not None
            )
            ent["sha256_column_equal"] = r["SHA-256"] == o["sha256"]
            data = read(os.path.join(vol_dir, "out_o_all", r["File output"]))
            hashes = page_hashes(data, o["npages"])
            ent["dump_bytes"] = len(data)
            ent["dump_sha256_equal"] = hashlib.sha256(data).hexdigest() == o["sha256"]
            ent["dump_pages_equal"] = sum(
                a == b for a, b in zip(hashes, o["page_sha256"])
            )
            ent["truth_in_swap"] = true[name]["in_swap"]
            ent["swapped_equals_truth"] = r["Swapped"] == true[name]["in_swap"]
        ours[name] = ent
    for label, fname, dump_dir in (
        ("pid_a", "o_shmemfiles_a", "out_o_a"),
        ("pid_b", "o_shmemfiles_b", "out_o_b"),
    ):
        out = []
        for r in vol(fname):
            row = {"Path": r["Path"], "Holder PID": r["Holder PID"]}
            if r.get("File output") and r["File output"] != "Disabled":
                data = read(os.path.join(vol_dir, dump_dir, r["File output"]))
                row["dump_sha256"] = hashlib.sha256(data).hexdigest()
            out.append(row)
        ours[label] = out
    checks["3_6_ours_shmemfiles"] = ours

    # 7 ShmemPages vs mincore
    pages = vol("o_shmempages")
    shmem_pages = {}
    for name in OBJECTS:
        o, t = staged[name], true[name]
        rows = {r["Page index"]: r for r in pages if r["Path"] == our_path[name]}
        zram = sorted(i for i, r in rows.items() if r["Swap type"] is not None)
        shmem_pages[name] = {
            "rows": len(rows),
            "sources": dict(collections.Counter(r["Source"] for r in rows.values())),
            "swapped_pages_equal_truth": zram == t["in_swap_pages"],
            "n_swapped": len(zram),
            "truth_in_swap": t["in_swap"],
            "truth_resident": t["resident"],
            "page_sha_equal": sum(
                1 for i, r in rows.items() if r["SHA-256"] == o["page_sha256"][i]
            ),
            "swap_offsets": {
                i: r["Swap offset"]
                for i, r in rows.items()
                if r["Swap offset"] is not None
            },
        }
    checks["7_shmempages"] = {
        k: {kk: vv for kk, vv in v.items() if kk != "swap_offsets"}
        for k, v in shmem_pages.items()
    }

    # 8 YARA on buffers: zram.YaraScan vs truth pagemap, plus VmaYaraScan stock / with the layer
    ys = vol("o_yarascan")
    y8 = {}
    for name, pid in pid_of.items():
        heap = staged[name]["payload"]["heap"]
        base = int(heap["base"], 16)
        pm = true[name]["buffer"]["pagemap"]
        swapped = {i for i, p in enumerate(pm) if p["state"] == "swapped"}
        ent = {"truth_buffer": true[name]["buffer"]["pagemap_counts"]}
        for comp in ("$c2", "$key"):
            hits = [
                r
                for r in ys
                if r["Owner"] == "process"
                and r["PID"] == pid
                and r["Component"] == comp
            ]
            inbuf = {
                (r["Virtual address"] - base) // PAGE
                for r in hits
                if base <= r["Virtual address"] < base + heap["npages"] * PAGE
            }
            ent[comp] = {
                "hits_all": len(hits),
                "hits_in_buffer": len(inbuf),
                "buffer_pages_hit_equal_swapped": inbuf == swapped,
                "cgroups": dict(collections.Counter(r["Cgroup"] for r in hits)),
            }
        y8[name] = ent
    found_path = os.path.join(truth_dir, "strings_found.json")
    found = load(found_path) if os.path.exists(found_path) else {}
    y8["truth_strings_found"] = (
        {
            k: v
            for k, v in found.get("processes", found).items()
            if str(k).startswith("fl_")
        }
        if isinstance(found, dict)
        else None
    )
    for name in ("s_vmayara", "o_vmayara"):
        rows = vol(name)
        y8[name] = {
            str(p): dict(
                collections.Counter(r["Component"] for r in rows if r["PID"] == p)
            )
            for p in (pid_a, pid_b)
        }
    # swapped part of VmaYaraScan through the layer == zram.YaraScan process hits (PID, VA)
    vset = {(r["PID"], r["Offset"], r["Component"]) for r in vol("o_vmayara")}
    yset = {
        (r["PID"], r["Virtual address"], r["Component"])
        for r in ys
        if r["Owner"] == "process" and r["PID"] in (pid_a, pid_b)
    }
    y8["zram_yarascan_process_hits_subset_of_vmayara"] = {
        "yarascan": len(yset),
        "in_vmayara": len(yset & vset),
        "missing": sorted(yset - vset)[:10],
    }
    checks["8_yara_buffers"] = y8

    # 9 YARA in shmem files
    y9 = {}
    for name in OBJECTS:
        hits = [
            r for r in ys if r["Owner"] == "shmem file" and r["File"] == our_path[name]
        ]
        if name == "blob":
            want = true[name]["yara_pages_in_swap"]
        else:
            want = [p for p in elf_yara_pages if p in true[name]["in_swap_pages"]]
        y9[name] = {
            "hits": dict(collections.Counter(r["Component"] for r in hits)),
            "pages_hit": sorted({r["File page"] for r in hits}),
            "truth_yara_pages_in_swap": want,
            "cgroups": dict(collections.Counter(r["Cgroup"] for r in hits)),
        }
    checks["9_yara_shmem"] = y9

    # 10 slot owners and cgroup for every staged slot
    slots = vol("o_slots")
    by_slot = collections.defaultdict(list)
    for r in slots:
        if r["Swap type"] == 0:
            by_slot[r["Slot"]].append(r)
    s10 = {}
    for name, pid in pid_of.items():
        heap = staged[name]["payload"]["heap"]
        base = int(heap["base"], 16)
        ok_owner = ok_sha = n = 0
        cg = collections.Counter()
        for i, p in enumerate(true[name]["buffer"]["pagemap"]):
            if p["state"] != "swapped":
                continue
            n += 1
            rows = by_slot.get(p["swap_offset"], [])
            if any(
                r["Owner"] == "process"
                and r["PID"] == pid
                and r["Virtual address"] == base + i * PAGE
                for r in rows
            ):
                ok_owner += 1
            if rows and rows[0]["SHA-256"] == heap["sha256"][i]:
                ok_sha += 1
            if rows:
                cg[rows[0]["Cgroup"]] += 1
        s10["buffer_" + name] = {
            "swapped": n,
            "owner_pid_va_exact": ok_owner,
            "slot_sha256_equal_fill_time": ok_sha,
            "cgroups": dict(cg),
        }
    for name in OBJECTS:
        o = staged[name]
        ok_owner = ok_sha = n = 0
        cg = collections.Counter()
        for i, off in shmem_pages[name]["swap_offsets"].items():
            n += 1
            rows = by_slot.get(off, [])
            if any(
                r["Owner"] == "shmem file"
                and r["File"] == our_path[name]
                and r["File page"] == i
                for r in rows
            ):
                ok_owner += 1
            if rows and rows[0]["SHA-256"] == o["page_sha256"][i]:
                ok_sha += 1
            if rows:
                cg[rows[0]["Cgroup"]] += 1
        s10[name] = {
            "swapped": n,
            "owner_file_page_exact": ok_owner,
            "slot_sha256_equal_fill_time": ok_sha,
            "cgroups": dict(cg),
        }
    s10["owner_kinds_all_slots"] = dict(
        collections.Counter(rows[0]["Owner"] for rows in by_slot.values())
    )
    s10["memcg_swap_current_truth"] = truth["memcg"]["swap_current"]
    zfl_slots = sum(1 for rows in by_slot.values() if rows[0]["Cgroup"] == CGROUP)
    s10["slots_with_cgroup_zfl_stager"] = zfl_slots
    s10["slots_x_4096_vs_swap_current"] = [
        zfl_slots * PAGE,
        int(truth["memcg"]["swap_current"]),
    ]
    checks["10_slots"] = s10

    # distribution facts
    checks["fedora"] = {
        "devices": vol("o_devices"),
        "areas": vol("o_areas"),
        "slot_algorithms": dict(collections.Counter(r["Algorithm"] for r in slots)),
        "slot_states": dict(collections.Counter(r["State"] for r in slots)),
    }
    return res


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__.strip().splitlines()[-1].strip())
    truth_dir, vol_dir = sys.argv[1], sys.argv[2]
    res = analyse(truth_dir, vol_dir)
    with open(os.path.join(vol_dir, "analysis.json"), "w", encoding="utf-8") as handle:
        json.dump(res, handle, indent=1, default=str)
    for key, value in res["checks"].items():
        print(key, json.dumps(value, default=str)[:400])


if __name__ == "__main__":
    main()
