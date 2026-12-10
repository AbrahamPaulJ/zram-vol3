# Branch `kernels-bc`: samples B (Ubuntu HWE 7.0.0-43) and C (Debian 6.1.0-58)

Made 2026-12-11 in the worktree `zram-vol3-bc/`, rebased on master `75d262a`. Not pushed, not merged.

## Result

`tools/check_truth.py` on the rebased branch (WSL, Python 3.12, Volatility 3 2.28.2, own cache dir, one run each):

| sample | marker pages | swapped pages verified | per device | obj encoding | swap cache hits | pages/s |
|---|---|---|---|---|---|---|
| B 7.0.0-43 | 16,384 / 16,384 | **12,285 / 12,285** | lzo-rle 4,187/4,187, lz4 4,155/4,155, zstd 3,943/3,943 | V2 (9,214 objects, 164 spanning) | 0 | 2,764 |
| C 6.1.0-58 | 16,384 / 16,384 | **12,800 / 12,800** | lzo-rle 4,096/4,096, lz4 4,608/4,608, zstd 4,096/4,096 | V1 (9,600 objects, 94 spanning) | 0 | 2,438 |
| A 6.8 (regression) | 16,384 / 16,384 | 12,260 / 12,260 | 4,137 / 4,049 / 4,074, all verified | V1 (9,195) | 0 | 1,833 |
| smoke 6.8 (regression) | 16,384 / 16,384 | 9,955 / 9,955 | lzo-rle | V1 (7,466) | 0 | 2,111 |

Every page kind (text, random, same, halfz) is verified on B and C, both present and swapped (per kind rows in
`results/check_truth_*.txt`). Earlier runs of the same code under load measured B 2,178 to 2,569 and C 1,562 to
2,975 pages/s; the WSL was shared with another agent's Volatility jobs, so treat the column as a range, not a
benchmark. pages/s includes the page walk.

`linux.zram.Devices` equals the guest's `mm_stat` on every device of B and C (pages stored = orig_data_size / 4096,
compressed bytes, same pages, huge pages, pool pages = mem_used / 4096): `results/*.linux.zram.Devices.txt`.

Unit tests (Windows venv): **725 passed, 12.2 s**. `ruff check` and
`ruff format --check`: clean.

## What was wrong and what changed

1. **C: the layer was never installed, silently.** dwarf2json types `swap_info` as the unsized
   `extern struct swap_info_struct *swap_info[]` (array count 0) in both the Debian 6.1 and the Ubuntu 7.0 ISF,
   so `range(min(nr_swapfiles, table.vol.count))` was empty. `discovery.swap_info_pointer()` now indexes the
   array by hand, bounded by `nr_swapfiles` (capped at 32, above MAX_SWAPFILES). Once found, C needed nothing
   else: zsmalloc being a module only removes its static symbols, and the reader never used any (pool, size
   classes and zspages are reached from `zram->mem_pool` and `struct page`, types only).
2. **B: install failed with `int() argument must be ... not 'StructType'`.** `swap_info_struct.inuse_pages` is an
   `atomic64_t` on 7.0. `discovery._counter()` reads `.counter` when the member has one.
   After 1 and 2, B passed with no further change: the `zram_table_entry` handle + anonymous `attr` union, the
   same-filled word in `handle`, `comp_algs`, `zpdesc` (same words of `struct page`), the zspage bitfields and
   the V2 obj encoding were already handled.
3. **Version from the ISF, not the banner.** `kernel.module_version()`: the ISF's own `linux_banner`
   `constant_data` first (it describes exactly the kernel whose types are used), then the image banner, then
   struct layouts (`struct zpdesc` means 6.14 or later; 4 `size_class.fullness_list` entries mean 6.1 or
   earlier, 12 mean 6.2 or later). Used by `discovery.zram_devices` and `ZramSwapLayer`. The version only orders
   the obj encodings; the `handle | 1` header check still decides.
4. **Swap cache on 6.18+ (swap table).** 7.0 has no `swapper_spaces`; the cache lives in
   `swap_info[type]->cluster_info[offset / SWAPFILE_CLUSTER].table[offset % SWAPFILE_CLUSTER]` (0 empty, bit 0 set
   a shadow, otherwise a folio pointer; `mm/swap_table.h` at v7.0). The scheme is picked from the ISF
   (`swapper_spaces` symbol, else `swap_cluster_info.table`). `SWAPFILE_CLUSTER` comes from
   `struct swap_table.entries` (512 on B) or is probed (512, then 256). A hit must pass two checks: `folio->swap`
   names this type and covers this offset, and the folio's first offset holds the same folio in the same
   cluster; so a wrong cluster size or the 7.1 PFN table gives no hit rather than a wrong page.
   **On B the swap table is live but holds no folios**: per device 10 tables, 502 NULL; entries are shadows
   (5,119 / 5,119 / 4,641, matching the used slot counts in `linux.swap.Areas`) plus empties. So no marker page
   was in the swap cache (pagemap and the layer agree: every swapped marker page came from zram), and the
   folio path is proven by unit tests only. C (6.1) and A use the `swapper_spaces` XArray: 0 hits.
5. **Tests**: `tests/test_kernels_bc.py` (11 tests: unsized `swap_info`, atomic `inuse_pages`, version from ISF
   banner / image banner / structure, swap table hit + shadow + empty, cluster size from the ISF and probed for
   512 and 256 including the case where the wrong size lands on another folio, large folio, foreign
   `folio->swap`, scheme choice); `tests/synthetic.py` gained `extra_types`, `constant_data`, `swap_info_count`,
   a `cluster_info` member and `add_swap_table()`; real-kernel fixtures `tests/vectors/B-7.0.0-43.pages.json`
   (zstd device, V2) and `tests/vectors/C-6.1.pages.json` (lz4 device, V1), 12 pages each, checked by the now
   per-kernel `tests/test_real_fixture.py` (flag bits: B ZRAM_SAME 13, C 14; HUGE 17 on both).

## Not ours, noted

- Stock `linux.lsmod.Lsmod` fails on B in Volatility 3 2.28.2 (`StructType has no attribute ... taint_flag.module`
  in `tainting.py`): 7.0's `struct taint_flag` has no `module` member. Upstream incompatibility, unrelated to
  zram; seen by the VM agent in `vm/SAMPLES.md`.

## How to merge

```
git -C zram-vol3 merge --ff-only kernels-bc     # if master is still 75d262a
git -C zram-vol3 merge kernels-bc               # otherwise
git -C zram-vol3 worktree remove ../zram-vol3-bc && git -C zram-vol3 branch -d kernels-bc   # afterwards
```

Expected conflicts: none at `75d262a` (`git merge-tree` was clean before the rebase, and the rebase applied
cleanly). Files both sides tend to touch: `tests/synthetic.py` (this branch adds parameters to `build_isf`,
`add_swap_areas` and `Machine`; all default to the old behaviour), `plugins/zram_support/layers.py` (3 lines:
`module_version` instead of `kernel_version`), `plugins/zram_support/discovery.py`. `tools/` and `README.md` are
untouched here. README numbers for B and C can be taken from the table above.

## Reproduce

The runs used a wrapper that sets `constants.CACHE_PATH` to `~/volvm/volcache-bc2` before running
`tools/check_truth.py` (to avoid the shared identifier cache lock); a `--cache-path` option in `check_truth.py`
would do the same. Then, from this folder in WSL:

```
python3 tools/check_truth.py ~/volvm/samples/B-7.0.0-43.elf ~/volvm/symbols-hwe ~/volvm/truth/B-7.0.0-43/marker.json --json results/check_truth_B-7.0.0-43.json
python3 tools/check_truth.py ~/volvm/samples/C-6.1.elf ~/volvm/symbols-deb12 ~/volvm/truth/C-6.1/marker.json --json results/check_truth_C-6.1.json
vol -q --cache-path ~/volvm/volcache-bc2 -p plugins -s ~/volvm/symbols-hwe -f ~/volvm/samples/B-7.0.0-43.elf linux.zram.Devices
```

The first run per ISF builds the cache (about 5 min each); later runs take 25 to 45 s end to end.
