# zram for Volatility 3

A Volatility 3 translation layer and plugins that make Linux **zram** pages (compressed swap held in
RAM, on the zsmalloc allocator) readable to every existing Linux plugin. Without it, Volatility 3
treats a page swapped to zram as missing; with it, the page is decompressed on demand and read like
any resident page. No framework patch and no change to any plugin: only `-p zram-vol3/plugins`.

Status: **work in progress** (2026-12-11). Every number below comes from a file in `results/`,
produced by the scripts in `tools/` (see "Reproducing the numbers"); `tools/check_claims.py` fails
if this README holds a number that is not in those files.

## Install

Tested on Ubuntu 24.04 (WSL 2), Python 3.12, in a fresh virtual environment, with Volatility 3
**2.28.2 from PyPI** and with **`develop`** (2.29.0, commit `d65e75a`):

```
python3 -m venv venv && . venv/bin/activate
pip install volatility3==2.28.2 lz4 zstandard yara-python
# or, for develop: pip install git+https://github.com/volatilityfoundation/volatility3@develop lz4 zstandard yara-python
git clone <this repository> zram-vol3
```

- `lz4` and `zstandard` are optional: without `lz4` a pure-Python LZ4 decoder is used; without
  `zstandard` (or Python 3.14's `compression.zstd`) zstd pages are reported as unreadable. LZO and
  LZO-RLE, the kernel default, need nothing extra.
- `yara-python` is only for the `linux.vmayarascan` example below.
- The unit tests also need `pip install pytest`.

## Samples and symbols

The ISF must include zram.ko's types (zram is a module), so the samples come with their own symbol
file. Put it in a directory and pass that directory with `-s` (or copy it under
`volatility3/symbols/linux/`):

| File | Bytes | sha256 |
|---|---|---|
| `A-6.8.elf` (lab: three zram devices, lzo-rle / lz4 / zstd) | 2,164,459,643 | `884503350cc40b2cc9f7f5abf50dac88d03a3b73b9bf5239acf2692d5e97d875` |
| `D-6.8.elf` (scenario: Ubuntu defaults, attacker session, implant) | 2,164,459,643 | `ec6f439ba83c345febd7ac64c10dcf0ecbf2dc9cd28b95f9231620be18fbb017` |
| `symbols/6.8.0-147-generic.json.xz` (vmlinux + zram.ko) | | |

Download location: not published yet. Both images are QEMU `dump-guest-memory` ELF cores of an
Ubuntu 24.04 guest, kernel 6.8.0-147-generic; ground truth was recorded inside the guest
(`vm/SAMPLES.md` in the entry folder).

To build an ISF for your own image:
`dwarf2json linux --elf vmlinux --elf-types zram.ko --system-map System.map | xz > symbols/linux/NAME.json.xz`.
If the ISF has no zram types, Volatility runs as usual and logs that command.

## Quick start (sample D)

```
vol -p zram-vol3/plugins -s symbols -f D-6.8.elf linux.zram.Devices
vol -p zram-vol3/plugins -s symbols -f D-6.8.elf linux.bash.Bash --pid 1436
vol -p zram-vol3/plugins -s symbols -f D-6.8.elf --zram-disable linux.bash.Bash --pid 1436   # the stock view
vol -p zram-vol3/plugins -s symbols -f D-6.8.elf linux.zram.Coverage --pid 1436 1462 700
```

`--zram-disable` is an automagic option, so it goes before the plugin name. Most of each run's
time is Volatility loading the symbol file (timings below).

## Before / after on a realistic image (sample D)

Ubuntu's own `systemd-zram-generator` defaults (zram0, lzo-rle, swappiness 60), an SSH attacker
session (bash PID 1436), a toy implant holding a fake C2 URL and key (python3 PID 1462), redis with a
planted credential (PID 700), then memory pressure from `stress-ng`. Same commands, same Volatility;
"before" adds `--zram-disable`. Source: `results/before_after.json` (release) and
`results/before_after_develop.json` (develop, same counts).

| Question | Before | With the layer | Ground truth (guest) |
|---|---|---|---|
| `linux.bash.Bash --pid 1436`: typed commands recovered | 0 of 14 | **14 of 14**, with times, plus 1 row that is not a command (below) | 14 |
| `linux.vmayarascan` (toy rule) on the implant: hits | 70 | **4,006** | 4,006 in the process (70 on resident pages) |
| `linux.proc.Maps --dump` on the implant: non-zero pages | 2,381 | **3,671** | 2,419 resident, 1,305 swapped |
| `linux.zram.Coverage`: swapped pages recovered (bash / implant / redis) | | **427 / 1,305 / 329**, all of them | 427 / 1,305 / 329 swapped |
| `linux.zram.Devices` against the guest's `mm_stat` | | same-filled 378, huge 9, compressed 9,931,842 bytes, pool 2,920 pages: all equal | |
| `linux.psaux`, `linux.envars` for the three PIDs | | identical output | |

The extra bash row, command `part))` with the same timestamp as `uname -a`, is real heap data, not a
decoding error: `tools/bash_rows.py` shows its two pointers lead to the tail of a bash-completion
glob pattern (`...@(crdownload|part))`) and to `uname -a`'s own timestamp string, so the stock
plugin's heuristic (any pointer to a string followed by a pointer to `#` plus digits) accepts it.
The same tool checks the layer against the guest for that process: swap entry decoded from every
PTE equals the guest's pagemap for 427 of 427 swapped pages, and all 21 planted strings the guest
found in `/proc/1436/mem` are read back at the same addresses. With the heap swapped out, stock
Volatility shows none of this.

Timings (`results/timings.tsv`): wall time of the whole `vol` run, WSL 2 with 8 cores, two
interleaved runs each, same cache. "Earlier" is this layer before the speed fix (commit `c66d276`);
every variant printed the same rows.

| Plugin | Stock | With the layer | Earlier version of the layer |
|---|---|---|---|
| `linux.bash.Bash --pid 1436` | 16.7 / 16.4 s | 20.7 / 19.8 s | 20.8 / 20.3 s |
| `linux.vmayarascan --pid 1462` | 18.4 / 16.5 s | 19.6 / 19.4 s | 35.4 / 32.1 s |
| `linux.pslist` (reads no swapped page) | 16.2 / 15.6 s | 17.4 / 17.3 s | 16.3 / 16.4 s |
| `linux.zram.Coverage --pid 1396` on sample A | | 20.3 / 19.7 s | 55.2 / 53.8 s |

With the layer, bash also has work stock does not: it parses the 15 recovered entries from heap pages
that stock reads as missing. About 1 s is fixed cost: finding the swap areas and then making
Volatility forget the types it resolved for that (see "No side effects").

## Sample A: every marker page checked

Same kernel, three zram swap devices at equal priority (lzo-rle, lz4, zstd), a marker process
(PID 1396) with 16,384 pages whose SHA-256 was recorded in the guest at fill time, and the guest's
pagemap read right before the dump. `tools/check_truth.py` reads every page through the process
layer Volatility builds and compares (`results/check_truth_A.json`):

| Check | Result |
|---|---|
| Marker pages whose SHA-256 matches | **16,384 / 16,384** (12,260 swapped, the rest resident) |
| per device | lzo-rle 4,137 / 4,137, lz4 4,049 / 4,049, zstd 4,074 / 4,074 |
| Swap entry decoded from each PTE equals pagemap | 12,260 / 12,260 |
| zsmalloc objects behind those pages | 9,195, all obj encoding V1 (as for 6.8); 129 span two pages |
| Swap cache | checked for every swapped page: 0 hits (the marker was idle) |
| Swapped pages read through the process layer | 2,130 pages/s (12,260 reads in 5.8 s), each read cold, page walk included |
| `linux.zram.Devices` against `mm_stat`, three devices | all equal (`results/before_after.json`) |

## No side effects

With the layer installed, the only pages that change are those behind a zram swap entry:

- The kernel layer keeps the class the framework chose: QEMU dumps get a plain `Intel32e` from the
  VMCOREINFO stacker, so the layer becomes `ZramIntel32e`; banner-stacked dumps get
  `LinuxZramIntel32e`. PROT_NONE pages and the physical address mask behave as in stock Volatility.
- Reading `swap_info[]` makes Volatility resolve a large part of the kernel's types, and it keeps
  resolved types for good. Plugins that attach their own classes later (`linux.ip` does, for
  `net_device`) would then get plain structures, so the automagic makes the symbol space forget
  them again.
- `tools/side_effects.py` runs 37 stock Linux plugins with and without `--zram-disable` on a
  non-zram sample and on sample D and compares every line (`results/side_effects.json`).

## How a swapped page is read

1. The page walk ends in a non-present PTE holding a swap entry: type in bits 59..63, offset stored
   inverted in bits 9..58 (L1TF mitigation).
2. The kernel layer's `_translate` maps that to `swap_layers/swap_layers<type>`, a `ZramSwapLayer`,
   at byte `offset * 4096`. Types without a zram layer raise the framework's
   `SwappedInvalidAddressException` (disk swap) or the original page fault (migration, hwpoison,
   device and marker entries).
3. `ZramSwapLayer` checks the swap cache first (`swapper_spaces[type][offset >> 14]`, an XArray),
   because a page there is the current copy. Otherwise it reads `zram->table[offset]`.
4. Same-filled slots expand their 8-byte word; huge slots are stored raw; compressed slots go through
   zsmalloc (handle, obj, `struct page`, zspage, size class, object header check, second page if the
   object spans) and the device's algorithm.

## What works

| Part | State |
|---|---|
| Pure-Python LZO1X and LZO-RLE decoder | Written from the kernel's `Documentation/staging/lzo.rst`. Passes the vectors from the kernel's own `lib/lzo/lzo1x_compress.c` (built as a userspace harness) and from liblzo2 |
| lz4 / lz4hc, zstd, deflate | `lz4` package or a pure-Python block decoder; `zstandard` (or `compression.zstd` on Python 3.14+); `zlib`. A missing package is reported, never guessed |
| x86_64 swap PTE decoding | `__swp_type` / `__swp_offset` with the L1TF inverted offset |
| zsmalloc object reader | Three obj encodings (up to 6.8, 6.9 to 7.2, 7.3+), each for 52- and 46-bit physical address builds, objects spanning two pages, huge zspages; every object's `handle \| OBJ_ALLOCATED_TAG` header is checked and the encodings are retried until one matches |
| zram slot decoding | Compressed, same-filled, huge, written back, empty; flag bits and `ZRAM_FLAG_SHIFT` come from `enum zram_pageflags` in the ISF; recompression priority selects the algorithm |
| Layers and automagic | `ZramSwapLayer`; `ZramIntel32e` / `LinuxZramIntel32e`; the `LinuxZramSwap` automagic finds zram swap areas from `swap_info[]` and installs the layers; process layers inherit them; `--save-config` / `-c`, `-r json` and volshell work with it |
| Plugins | `linux.swap.Areas`, `linux.zram.Devices`, `linux.zram.Pages`, `linux.zram.Coverage`, `linux.zram.Slots` |

## Still needs a real image

- Kernels other than 6.8 (6.1, the 6.17 HWE kernel with zpdesc and the V2 encoding, 7.x): unit-tested
  on synthetic kernels only.
- Recompression (priority bits): impossible on Ubuntu 6.8 (`CONFIG_ZRAM_MULTI_COMP` off); unit-tested only.
- Written-back pages and a swap cache hit on a real image (both unit-tested on synthetic kernels).
- Kernels built without `CONFIG_X86_5LEVEL` (46-bit zsmalloc layouts): unit-tested only.

## Notes

- Volatility keeps one cache database per user. Two `vol` runs started at the same time can fail
  with `sqlite3.OperationalError: database is locked` (stock Volatility too); give parallel runs
  their own `--cache-path`.
- A configuration saved with `--save-config` while the layer was installed rebuilds the layer on
  `-c`; `--zram-disable` does not undo it there.
- `--parallelism threads` fails on these samples with stock Volatility 2.28.2 as well.

## Reproducing the numbers

All in WSL / Linux, from the repository root (`S` = symbol directory, `T` = truth directory of the
sample, from the VM pipeline):

```
python3 tools/check_truth.py A-6.8.elf S T/A-6.8/marker.json --json results/check_truth_A.json
python3 tools/before_after.py --vol venv/bin/vol --symbols S --scenario D-6.8.elf T/D-6.8 \
    --devices A-6.8.elf A-6.8.elf T/A-6.8 --rule toy_implant.yar --out results/before_after.json
python3 tools/bash_rows.py D-6.8.elf S T/D-6.8 1436 --json results/bash_rows_D.json
tools/time_plugins.sh venv/bin/vol S D-6.8.elf A-6.8.elf toy_implant.yar results/timings.tsv
python3 tools/repo_facts.py results/repo_facts.json
python3 tools/bench_codecs.py --json results/bench_codecs.json
python3 tools/check_claims.py
```

## Tests

`python -m pytest` (no image needed): 688 tests, all passing on release and develop (`results/repo_facts.json`). They cover the codecs
(vectors from real compressors), swap PTEs, synthetic kernel eras (5.15 to 7.x, flag layouts, table
entry layouts, obj encodings, spanning / huge / same-filled / written-back slots), the layers, the
automagic, `--save-config` reload and the swap cache (XArray, large folios) on a synthetic kernel
with real page tables, and raw values taken from a real 6.8 image. `ruff check` and
`ruff format --check` are clean.

## Prior work

Richard and Case, "In lieu of swap: Analyzing compressed RAM in Mac OS X and Linux", DFRWS 2014
(Volatility 2, zswap/zbud on Linux 3.11). This entry brings their transparent-decompression idea to
Volatility 3 for zram on zsmalloc.

## AI disclosure

Developed with Claude Code (Anthropic) as a coding assistant. Results are measured against ground
truth recorded inside the guest.

## Licence

Volatility Software License 1.0 (`LICENSE.txt`), the framework's own licence. No GPL code is
included: python-lzo and the kernel's LZO compressor are used only to generate test vectors.
