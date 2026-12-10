# zram for Volatility 3

A Volatility 3 translation layer and plugins that make Linux **zram** pages (compressed swap held in
RAM, on the zsmalloc allocator) readable to every existing Linux plugin. Without it, Volatility 3
treats a page swapped to zram as missing; with it, the page is decompressed on demand and read like
any resident page.

Status: **work in progress** (2026-12-11). This README is a stub; every number below is measured,
and everything not yet run on a real image says so.

## What works so far

| Part | State |
|---|---|
| Pure-Python LZO1X and LZO-RLE decoder (`plugins/zram_support/codecs/lzo.py`) | Written from the kernel's `Documentation/staging/lzo.rst`. Passes 248 vectors from the kernel's own `lib/lzo/lzo1x_compress.c` (built as a userspace harness) and from liblzo2 (lzo1x_1 and lzo1x_999) |
| lz4 / lz4hc, zstd, deflate | `lz4` package or a pure-Python block decoder; `zstandard` (or `compression.zstd` on Python 3.14+); `zlib`. A missing package is reported, never guessed |
| x86_64 swap PTE decoding | `__swp_type` / `__swp_offset` with the L1TF inverted offset (`arch/x86/include/asm/pgtable_64.h`) |
| zsmalloc object reader | Three obj encodings (up to 6.8, 6.9 to 7.2, 7.3+), each for 52- and 46-bit physical address builds, objects spanning two pages, huge zspages; every object's `handle \| OBJ_ALLOCATED_TAG` header is checked and the encodings are retried until one matches |
| zram slot decoding | Compressed, same-filled, huge, written back, empty; flag bits and `ZRAM_FLAG_SHIFT` come from `enum zram_pageflags` in the ISF; recompression priority selects the algorithm |
| `ZramSwapLayer`, `LinuxZramIntel32e` | The kernel layer's `swap_layers` plumbing (as used for Windows pagefiles) maps a swap PTE to the zram layer; process layers inherit it |
| `LinuxZramSwap` automagic | Finds zram swap areas from `swap_info[]` and installs the layers; `--zram-disable` gives the stock view |
| Plugins | `linux.swap.Areas`, `linux.zram.Devices`, `linux.zram.Pages`, `linux.zram.Coverage`, `linux.zram.Slots` |

### Measured on a real image

Sample `zram-smoke-6.8`: Ubuntu 24.04, kernel 6.8.0-147-generic, 2 GB QEMU guest, one lzo-rle zram
swap device, a marker process with 16,384 pages whose SHA-256 was recorded inside the guest at fill
time, and `/proc/PID/pagemap` read right before the dump.

| Check | Result |
|---|---|
| Marker pages verified by SHA-256 (`tools/check_truth.py`) | **16,384 / 16,384**, in three runs (9,955 swapped to zram: 4,977 compressed, 2,489 same-filled, 2,489 huge; 6,429 resident) |
| Swap entry decoded from each PTE equals pagemap (type, offset) | 9,955 / 9,955 |
| zsmalloc objects behind those pages | 7,466, all matched encoding V1 (as predicted for 6.8); 161 of them span two pages |
| Swapped pages read through the process layer | 442 to 609 pages/s over three runs, page walk included (WSL, Python 3.12) |
| `linux.zram.Devices` against the guest's `mm_stat` | same-filled 2,505, huge 2,489, compressed bytes 14,069,802, pool 3,790 pages (15,523,840 bytes): all equal |
| `linux.zram.Coverage --pid 7595` | 12,288 of 12,288 swapped pages recovered (100%) |
| `linux.vmaregexscan.VmaRegExScan --pid 7595 --pattern 'ZRAMGT\|zram-smoke-6.8\|'` (an unmodified core plugin) | 4,823 hits stock (`--zram-disable`), **12,291 hits** with the layer: +7,468, of which 7,466 are the swapped marker pages that carry the header |

Sample `A-6.8` (lab): same kernel, three zram swap devices at equal priority, lzo-rle / lz4 / zstd,
16,384 marker pages.

| Check | Result |
|---|---|
| Marker pages verified by SHA-256 | **16,384 / 16,384** (12,260 swapped, 4,124 resident) |
| per device | lzo-rle 4,137 / 4,137, lz4 4,049 / 4,049, zstd 4,074 / 4,074 |
| zsmalloc objects | 9,195, all V1; 129 span two pages |
| swap cache | looked up for every swapped page: 0 hits (the marker was idle) |
| Swapped pages read through the process layer | 508 to 587 pages/s |

### Before / after on a realistic image (sample `D-6.8`)

Ubuntu's own `systemd-zram-generator` defaults (zram0, lzo-rle, swappiness 60), an SSH attacker
session, a toy implant holding a fake C2 URL and key, redis with a planted credential, then memory
pressure from `stress-ng`. Same commands, same Volatility 3 2.28.2; "with layer" only adds
`-p zram-vol3/plugins`. Ground truth from inside the guest.

| Question | Stock | With layer | Ground truth |
|---|---|---|---|
| `linux.bash.Bash`: attacker commands recovered | 0 of 14 | **14 of 14** (with send times; plus one non-command row `part))` from the plugin's heap scan) | 14, heap 100% in zram |
| `linux.vmayarascan` (toy rule) on the implant: hits | 70 | **4,006** | 2,003 C2 URL + 2,003 key |
| `linux.proc.Maps --dump` (implant): non-zero pages | 2,381 | **3,671**; 1,290 of the 1,305 swapped pages now non-zero, the other 15 are same-filled zero pages | 2,419 present, 1,305 swapped |
| `linux.zram.Coverage`: swapped pages recovered | (layer off) | bash 427 / 427, implant 1,305 / 1,305, redis 329 / 329 | |
| `linux.zram.Devices` vs `mm_stat` | | same 378, huge 9, compressed 9,931,842 bytes, pool 2,920 pages = 11,960,320 bytes: all equal | |
| `linux.psaux`, `linux.envars` | complete | unchanged | |
| Time, `linux.bash.Bash` / `vmayarascan` (WSL) | 14.4 s / 17.9 s | 27.6 s / 37.0 s | |
| Time, `linux.pslist.PsList` (no swapped reads) | 17.8 s | 16.1 to 19.6 s | |

### Decompression speed

`tools/bench_codecs.py`, Windows, Python 3.11, per page the fastest of repeated decodes (the PC is
shared with a VM, so absolute numbers move by up to 2x between runs; read them as orders of magnitude).

| Decoder | pages/s |
|---|---|
| lzo-rle, pure Python, all 48 test pages | 6,361 |
| lzo-rle, pure Python, text and heap pages only | 1,352 |
| lzo, pure Python | 3,171 |
| lz4, pure Python fallback | 2,339 |
| lz4 package | 123,046 |
| zstandard package | 49,434 |
| zlib (deflate) | 23,228 |

The pure-Python LZO decoder was made 1.5x faster by dropping per-byte bounds-check calls (bounds still
enforced: an index past the end raises, and every slice is checked); measured interleaved in one
process against the previous version (3,056 to 4,623 pages/s on all pages).

## Still needs a real image

- Kernels other than 6.8 (6.1, the 6.17 HWE kernel with zpdesc and the V2 encoding, 7.x): unit-tested
  on synthetic kernels only.
- Recompression (priority bits): impossible on Ubuntu 6.8 (`CONFIG_ZRAM_MULTI_COMP` off); unit-tested only.
- Written-back pages and a swap cache hit on a real image (both unit-tested on synthetic kernels).
- Kernels built without `CONFIG_X86_5LEVEL` (46-bit zsmalloc layouts): unit-tested only.
- `--save-config` / `-c` round trip of the replaced layer.

## How a swapped page is read

1. The page walk ends in a non-present PTE holding a swap entry: type in bits 59..63, offset stored
   inverted in bits 9..58 (L1TF mitigation).
2. `LinuxZramIntel32e._translate` maps that to `swap_layers/swap_layers<type>`, a `ZramSwapLayer`,
   at byte `offset * 4096`. Types without a zram layer raise the framework's
   `SwappedInvalidAddressException` (disk swap) or the original page fault (migration, hwpoison,
   device and marker entries).
3. `ZramSwapLayer` checks the swap cache first (`swapper_spaces[type][offset >> 14]`, an XArray),
   because a page there is the current copy. Otherwise it reads `zram->table[offset]`.
4. Same-filled slots expand their 8-byte word; huge slots are stored raw; compressed slots go through
   zsmalloc (handle, obj, `struct page`, zspage, size class, object header check, second page if the
   object spans) and the device's algorithm.

## Usage

```
vol -p zram-vol3/plugins -f IMAGE linux.bash.Bash             # stock plugins now read zram pages
vol -p zram-vol3/plugins -f IMAGE linux.zram.Coverage --pid 1234
vol -p zram-vol3/plugins -f IMAGE --zram-disable linux.bash.Bash   # the "before" view
```

The ISF must include zram.ko's types (zram is a module):
`dwarf2json linux --elf vmlinux --elf-types zram.ko --system-map System.map > kernel.json`.

## Tests

`python -m pytest` (no image needed): 676 tests, 19 to 53 s depending on machine load. They cover the codecs (581 vectors from
real compressors), swap PTEs, nine synthetic kernel eras (5.15, 6.1, 6.8, 6.12, 6.14, 6.18, 7.x, and 46-bit 6.8 / 6.12 builds: flag layouts,
table entry layouts, obj encodings, spanning / huge / same-filled / written-back slots), the layers and
the automagic and the swap cache (XArray, large folios) on a synthetic kernel with real page tables, and raw values taken from the real 6.8
image. `ruff check` and `ruff format --check` are clean.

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
