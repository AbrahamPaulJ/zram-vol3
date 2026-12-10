# Branch `u1-u3`: shmem pages from zram (U3) and the slot owner index (U1)

Made 2026-12-11 in the worktree `zram-vol3-u3/`, branched from `kernels-bc`, then rebased on master `64ab850`
(kernels-bc merged + the four judge-test fixes). Not pushed, not merged. README.md and docs/ are untouched here
on purpose (another agent owns them on master); usage and numbers are below and in `results/`.

Spec: `../docs/strategy/u1-u3-verify.md` (structures per kernel, pass bars). Every number here comes from a
`results/*.json` file written by a script in `tools/`.

## Result

**U3: shmem pages from zram** (`tools/check_shmem.py`, `results/check_shmem_U3-probe-*.json`). Each probe page
is hashed from the file `linux.zram.ShmemFiles --dump` wrote and compared with the SHA-256 the guest took at fill
time; `linux.zram.ShmemPages` must also agree with the guest's `mincore` on resident vs swapped for every page.

| probe image | objects found | pages hash-equal (dump) | swapped pages (guest truth) hash-equal | resident/swapped = mincore | XArray entries seen | stock `pagecache` pages recovered: by path / given our inode address / of them swapped |
|---|---|---|---|---|---|---|
| 6.1 (Debian 6.1.0-58) | 6 of 6 | **3,109 / 3,109** | 2,048 / 2,048 | 3,109 / 3,109 | value order 0; resident folio order 0 and **order 9** (huge, 512 resident + 512 swapped) | 0 / 549 / 0 |
| 6.8 (Ubuntu 6.8.0-147) | 6 of 6 | **3,107 / 3,107** | 2,560 / 2,560 | 3,107 / 3,107 | value order 0, folio order 0 | 0 / 547 / 0 |
| 7.0 (Ubuntu 7.0.0-43) | 7 of 7 | **3,363 / 3,363** | 3,363 / 3,363 | 3,363 / 3,363 | value order 0 and **value order 9** (memfd_thp, huge: 2 entries each) | 0 / 0 / 0 |

Every object's dumped size equals `i_size` and the plugin's SHA-256 column equals the dumped file's hash (all 19
objects). Memfds are found with their holder PID (the probe's); the closed tmpfs and `/dev/shm` files (no holder)
only through the shmem superblocks and `shmem_swaplist`. Stock "before": `linux.pagecache.Files` never lists
the memfds (they live on `shm_mnt`), `InodePages --find` gives 0 pages for every tmpfs object (fully swapped:
`nrpages` 0; on 6.1 the partly resident huge file aborts with "Invalid cached page"), and even given the inode
address our plugin found, stock reads only resident pages (the 547 / 549 are the resident memfd pages on 6.8 /
6.1) and **0 swapped pages on all three kernels**. Times: ShmemFiles 22 / 35 / 41 s, ShmemPages 20 / 30 / 30 s
(6.1 / 6.8 / 7.0, warm cache, end to end).

**U1: slot owner index** (`tools/check_owners.py`, `results/check_owners_*.json`; one `linux.zram.Slots -r json`
run per image).

| image | truth | swapped truth pages attributed to the right owner | slot SHA-256 = fill-time SHA-256 | cgroup of those slots | used slots by owner | Slots time |
|---|---|---|---|---|---|---|
| A 6.8 | marker PID 1396 + exact VA | **12,260 / 12,260** | 12,260 | `/system.slice/zmarker.service` (all) | process 14,848, swap header 3 | 54.5 s |
| B 7.0.0-43 | marker PID 1411 + exact VA | **12,285 / 12,285** | 12,285 | `/system.slice/zmarker.service` (all) | process 14,863, swap header 3 | 61.5 s |
| C 6.1 | marker PID 633 + exact VA | **12,800 / 12,800** | 12,800 | `/system.slice/zmarker.service` (all) | process 15,280, swap header 3 | 38.6 s |
| U3 probe 6.1 | probe file path + page index | **2,048 / 2,048** | 2,048 | `/system.slice/u3probe.service` (all) | shmem 2,048, process 3,490, swap header 1, unattributed 1 | 27.7 s |
| U3 probe 6.8 | probe file path + page index | **2,560 / 2,560** | 2,560 | `/system.slice/u3probe.service` (all) | shmem 2,560, process 512, swap header 1 | 50.0 s |
| U3 probe 7.0 | probe file path + page index | **3,363 / 3,363** | 3,363 | `/system.slice/u3probe.service` (all) | shmem 3,363, process 2,036, swap header 1 | 51.9 s |

So every used slot on all six images has an owner except one: on the 6.1 probe, slot 65,954 (compressed, charged
to `u3probe.service`) is referenced by no PTE and no shmem XArray (not explained yet; a page between unmap and
slot free is the likely case, unverified). No slot on these images has more than one owner (no swapped COW page
shared after fork), so the child-row path is unit-tested only. Slot 0 of every device is the swap header.

**U1: YARA over every slot** (`tools/check_yara.py`, `results/check_yara_D-6.8.json`, rule
`vm/rules/toy_implant.yar`, sample D): `linux.zram.YaraScan` finds **3,936** hits, all with a process owner;
stock `linux.vmayarascan.VmaYaraScan` (through the zram layer) finds 4,006, of which 3,936 lie in swapped pages
(per `linux.zram.Pages`). **The two sets of (PID, virtual address, rule, string) are equal: 3,936 found by both,
0 only by either.** The other 70 VmaYaraScan hits are in resident pages. No hit crossed a page boundary. Times:
42.5 s (YaraScan, including the owner index), 39.9 s (VmaYaraScan), 40.4 s (Pages).

**Regression** (`results/u1u3_regression.json`): `tools/check_truth.py` on A, B, C and smoke, rerun on this
branch, equals the committed `results/check_truth_*.json` in every compared field (pages verified, swapped
verified per device, objects, spanning, swap cache hits, failures): A 12,260 / 12,260, B 12,285 / 12,285,
C 12,800 / 12,800, smoke 9,955 / 9,955 swapped pages verified.

## New plugins

| plugin | what it gives |
|---|---|
| `linux.zram.ShmemFiles` | one row per regular file on any shmem superblock (tmpfs mounts, `/dev/shm`, and the internal `shm_mnt` that holds memfds, SysV shm and shared anonymous memory): superblock, device, mount point, inode, kind (`tmpfs file`, `memfd`, `SysV shm`, `shared anonymous`, `internal shmem`), path, unlinked, size, pages, resident, swapped, recovered, in swap cache, unreadable, holes, on `shmem_swaplist`, holder PIDs (fd table or mapping), SHA-256 of the rebuilt file. `--dump` writes the file (resident + recovered pages, holes as zeros, cut to `i_size`). Filters `--pid`, `--path`, `--swapped`. |
| `linux.zram.ShmemPages` | one row per page of those files: index, source (`resident`, `zram`, `swap cache`, `disk swap`, `unreadable`), XArray entry order, swap type / offset, PFN, SHA-256. Same filters. |
| `linux.zram.Slots` 2.0.0 | as before, plus owner columns: Owner (`process`, `shmem file`, `swap cache only`, `swap header`, `unattributed`), PID, Comm, Virtual address, Inode, File, File page, Cgroup. A slot with several owners (COW-shared after fork) gets one child row per extra owner. `--no-owners` skips the process and shmem walks (cgroup still read). |
| `linux.zram.YaraScan` | YARA (stock `yarascan` options: `--yara-string`, `--yara-file`, ...) over every readable slot, one row per hit and owner, with the owner columns; for a process owner, Virtual address is the hit's own address. Offered only when yara-python or yara-x imports (as stock `yarascan`). |

Usage (from a clone, WSL):

```
vol -p plugins -s SYMBOLS -f IMAGE linux.zram.ShmemFiles --swapped
vol -p plugins -s SYMBOLS -f IMAGE -o out linux.zram.ShmemFiles --path /dev/shm/x.bin --dump
vol -p plugins -s SYMBOLS -f IMAGE linux.zram.ShmemPages --pid 1559
vol -p plugins -s SYMBOLS -f IMAGE -r json linux.zram.Slots
vol -p plugins -s SYMBOLS -f IMAGE linux.zram.YaraScan --yara-file rules.yar
```

## How it works (support modules)

- `zram_support/xarray.py`: an XArray walker that yields (index, order, entry) for every canonical entry. It keeps
  value entries (swap) and folds sibling slots into the entry's order (a 7.0 2 MiB shmem folio swapped whole is
  one order-9 value entry plus 7 siblings in a shift-6 node), skips retry / zero entries, and drops only the
  unreadable subtree on a smeared node. Stock 2.28.2 drops value entries and aborts the inode on siblings.
- `zram_support/shmem.py`: shmem superblocks (`super_blocks`, `s_type == &shmem_fs_type`), their `s_inodes`,
  plus anything on `shmem_swaplist` not found there; `swaplist` found inside nested anonymous unions (6.8, 7.0);
  path from the first dentry alias up to the superblock root, prefixed with the mount point from
  `linux.mountinfo` (tmpfs inode numbers restart at 2 on every mount, so files are keyed by inode address, and
  the path tells mounts apart); memfd / SysV / shared anonymous names from the pseudo dentry on `shm_mnt`.
  Page j of a value entry is swap offset + j through the kernel layer's `ZramSwapLayer.page` (swap cache first);
  page j of a folio is `struct page` + j. Types without a zram layer are `disk swap` (type below
  `nr_swapfiles`) or `unknown swap type`.
- `zram_support/owners.py`: `SlotOwnerIndex` (a) every swap PTE of every task with an `mm` (each `mm` once),
  (b) every value entry of every shmem file; `SwapCgroups` reads `swap_cgroup_ctrl` in the page layout
  (<= 6.13: `map` = `struct page *[length]`, 2,048 u16 ids per page) or the array layout (6.14+: u16 at
  `map + 2 * offset`), maps the id through `mem_cgroup_idr` (IDR, + `idr_base`), `mem_cgroup_ids` (Fedora 6.19)
  or `mem_cgroup_private_ids` (7.0), checks `mem_cgroup.id` equals the id, and builds the path from
  `css.cgroup->kn` (`parent` or `__parent`). Slot 0 is the swap header.

## What was wrong along the way

- Child templates of named types are `ReferenceTemplate`s: `dentry.d_u` failed with "Template contains no
  information about its structure" on 7.0. `shmem.resolve()` looks them up in the symbol space.
- `layer.canonicalize()` must get a masked address: on an already canonical one it returned
  `0x1_0000_8880_...` (found by the synthetic test, not by the real images, whose symbol addresses happened to
  work). Every canonicalisation in the new code masks first.
- The first test suite rebuilt the synthetic machine per test (+4 s); the shmem world fixture is now
  module-scoped (42 new tests in 1.3 s).

## Tests

Windows venv, volatility3 2.28.2: **770 passed in 9.2 s** (725 before + 45 new), `ruff check` and
`ruff format --check` clean. New files:

- `tests/test_xarray.py` (9): empty / single-entry heads, value and folio entries, retry and zero entries,
  stray siblings, sibling orders 1, 2 and 4 in a leaf, an order-9 entry in a shift-6 node next to an order-6
  entry, three levels, corrupt trees (node pointer at shift 0, child at the wrong shift, unreadable node),
  swap entry round trip.
- `tests/test_shmem.py` (29, 9 tests x 3 layouts + 2): a synthetic kernel with three shmem superblocks and an
  ext4 one: enumeration, paths and kinds (tmpfs, memfd, SysV, shared anonymous, a swaplist-only unlinked file),
  inode number 2 on two mounts, `swaplist` as a direct member (6.1) and two anonymous levels down (6.8 / 7.0),
  every page source (resident, zram compressed / same-filled / huge, written back, empty slot, disk swap type,
  non-swap type, swap cache, hole), a single entry at `xa_head`, an order-1 swap entry and an order-2 folio,
  `i_size` cut-off, the shmem part of the owner index, nested anonymous member offsets.
- `tests/test_owners.py` (7): both `swap_cgroup` layouts (ids on two pages, past `length`, no map, packed
  halves), `idr_base` 0 and 1, an IDR slot whose `mem_cgroup.id` disagrees (rejected), `mem_cgroup_ids`
  (Fedora 6.19), no `swap_cgroup_ctrl`, the process owner index (two tasks sharing an `mm` walked once, a
  COW-shared slot with two owners, disk and non-swap types), the owner fallbacks (swap cache only, swap
  header, unattributed, `--no-owners`).

## Untested

- **Real-image paths never hit on the samples**: a shmem page found in the swap cache (In swap cache 0 on every
  probe); a slot with two owners; SysV shm and shared anonymous files with swapped pages; shmem pages on a disk
  swap device; written-back zram slots under a shmem file. Each has a unit test only.
- **Fedora 6.19** (`mem_cgroup_ids`): unit test only, until sample F exists (`vm/18_fedora_run.sh`).
- **YaraScan on shmem pages**: D has no shmem hits; the owner columns for shmem hits come from the same index
  that check_owners proved on the probes, but no YARA rule was run over a probe image.
- **The one unattributed slot** on the 6.1 probe (above) is not explained.
- **`linux.zram.ShmemFiles` on `develop` (2.29.0)**: only release 2.28.2 was run here.
- **Matches across a page boundary**: YaraScan scans each slot as its own page, so a string split over two
  swapped pages is found by VmaYaraScan but not by YaraScan (0 such hits on D; the tool counts them).
- Holder PIDs come from fd tables and `vm_file` only; a file kept alive by something else (a SysV segment with
  no attached process, a pinned kernel reference) shows no holder.

## How to merge

```
git -C zram-vol3 merge u1-u3            # master has moved (README, docs/paper.md, results/, tools/)
git -C zram-vol3 worktree remove ../zram-vol3-u3 && git -C zram-vol3 branch -d u1-u3   # afterwards
```

Files this branch adds: `plugins/zram_support/{xarray,shmem,owners}.py`, `tests/test_{xarray,shmem,owners}.py`,
`tools/check_{shmem,owners,yara}.py`, `results/check_{shmem,owners,yara}_*.json`, `results/u1u3_regression.json`,
this file. Files it changes: `plugins/linux/zram.py` only (new imports, `Slots` 2.0.0 with owner columns, three
new plugin classes). Expected conflicts: none in code (master's other agent edits README.md, docs/, tools/ and
results/; this branch adds new files there and edits none of the existing ones). After the merge, run
`tools/check_claims.py` on the README once U1/U3 numbers are written into it (they trace to the results files
above).

## Reproduce

All runs in WSL with a private cache (`~/volvm/volcache-u1u3`, a copy of `volcache-u3`), plugins from this
worktree, one `vol` at a time:

```
python3 tools/check_shmem.py ~/volvm/samples/U3-probe-7.0.elf ~/volvm/symbols-hwe ~/volvm/truth/U3-probe-7.0 --cache-path ~/volvm/volcache-u1u3 --json results/check_shmem_U3-probe-7.0.json
python3 tools/check_owners.py ~/volvm/samples/A-6.8.elf ~/volvm/symbols --marker ~/volvm/truth/A-6.8/marker.json --cache-path ~/volvm/volcache-u1u3 --json results/check_owners_A-6.8.json
python3 tools/check_owners.py ~/volvm/samples/U3-probe-7.0.elf ~/volvm/symbols-hwe --probe ~/volvm/truth/U3-probe-7.0 --cache-path ~/volvm/volcache-u1u3 --json results/check_owners_U3-probe-7.0.json
python3 tools/check_yara.py ~/volvm/samples/D-6.8.elf ~/volvm/symbols ../vm/rules/toy_implant.yar --cache-path ~/volvm/volcache-u1u3 --json results/check_yara_D-6.8.json
```

(6.1: `symbols-deb12`, 6.8: `symbols`, 7.0 and B: `symbols-hwe`; C: `symbols-deb12`.)
