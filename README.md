# zram for Volatility 3

A Volatility 3 translation layer and plugins that make Linux **zram** pages (compressed swap held in
RAM, on the zsmalloc allocator) readable to every existing Linux plugin. Without it, Volatility 3
treats a page swapped to zram as missing; with it, the page is decompressed on demand and read like
any resident page.

Status: **work in progress** (written 2026-12-11). This README is a stub; the numbers below are
measured, and everything not yet run on a real image says so.

## What works so far

| Part | State |
|---|---|
| Pure-Python LZO1X and LZO-RLE decoder (`plugins/zram_support/codecs/lzo.py`) | Written from the kernel's `Documentation/staging/lzo.rst`. Passes 248 vectors from the kernel's own `lib/lzo/lzo1x_compress.c` (built as a userspace harness) and from liblzo2 (lzo1x_1 and lzo1x_999) |
| lz4 / lz4hc, zstd, deflate | `lz4` package or a pure-Python block decoder; `zstandard` (or `compression.zstd` on Python 3.14+); `zlib`. A missing package is reported, never guessed |
| x86_64 swap PTE decoding | `__swp_type` / `__swp_offset` with the L1TF inverted offset (`arch/x86/include/asm/pgtable_64.h`) |
| zsmalloc object reader | Three obj encodings (up to 6.8, 6.9+, 2026 class-in-obj), objects spanning two pages, huge zspages; every object's `handle \| OBJ_ALLOCATED_TAG` header is checked and the encodings are retried until one matches |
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
| Marker pages verified by SHA-256 (`tools/check_truth.py`) | **16,384 / 16,384** (9,955 swapped to zram: 4,977 compressed, 2,489 same-filled, 2,489 huge; 6,429 resident) |
| Swap entry decoded from each PTE equals pagemap (type, offset) | 9,955 / 9,955 |
| Swapped pages read through the process layer | 524 pages/s, including the page walk (WSL, Python 3.12) |

### Decompression speed (4 KiB pages/s, Windows, Python 3.11, `tools/bench_codecs.py`)

| Decoder | pages/s |
|---|---|
| lzo-rle, pure Python, mixed pages | 3,204 |
| lzo-rle, pure Python, text / heap / sparse pages | 1,053 |
| lzo, pure Python | 1,351 |
| lz4, pure Python | 1,627 |
| lz4 package | 84,107 |
| zstandard package | 30,158 |
| zlib (deflate) | 13,670 |

## Still needs a real image

- Kernels other than 6.8 (6.1, the 6.17 HWE kernel with zpdesc and the V2 encoding, 7.x): unit-tested
  on synthetic kernels only.
- lz4 and zstd zram devices, recompression (priority bits), written-back pages, swap cache.
- `--save-config` / `-c` round trip of the replaced layer.

## Usage

```
vol -p zram-vol3/plugins -f IMAGE linux.bash.Bash             # stock plugins now read zram pages
vol -p zram-vol3/plugins -f IMAGE linux.zram.Coverage --pid 1234
vol -p zram-vol3/plugins -f IMAGE --zram-disable linux.bash.Bash   # the "before" view
```

The ISF must include zram.ko's types (zram is a module):
`dwarf2json linux --elf vmlinux --elf-types zram.ko --system-map System.map > kernel.json`.

## Tests

`python -m pytest` (no image needed). `ruff check` and `ruff format --check` are clean.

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
