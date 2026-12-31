# Reading compressed swap: zram support for Volatility 3

Abraham Paul Jaison

Volatility Plugin Contest 2026 entry. Version of 2026-12-24 (results of 2026-12-11). Every
measured number in this paper comes from a file in the repository's `results/` directory or from a
sample's truth archive; Appendix B lists which.

## Abstract

On many Linux systems swap is not a disk but zram, a compressed block device in RAM. It is the
default on Fedora (since Fedora 33; sample F here is its stock Cloud image), ChromeOS, Pop!_OS,
CachyOS and Raspberry Pi OS (section 2.7). A page swapped to zram is still in a full memory image,
compressed inside a zsmalloc object, but Volatility 3 treats it as missing: `linux.bash.Bash`,
`linux.vmayarascan.VmaYaraScan`, `linux.proc.Maps --dump` and others drop or zero-fill exactly the
pages of idle processes, and the output does not say so.

This entry is a Volatility 3 translation layer and eight plugins. The layer makes swapped
anonymous pages readable to every existing Linux plugin with no framework patch and no step beyond
`-p`. The plugins also rebuild tmpfs, `/dev/shm` and memfd files whose pages were swapped, where
fileless payloads are staged, and name the owner and memory cgroup of zram slots. Richard and
Case made compressed swap readable in Volatility 2 in 2014, for zswap; this entry extends that to
zram and zsmalloc in Volatility 3 and adds shmem file and slot owner views (section 3).

Every recovery result is checked against ground truth recorded inside the guest:

- On kernels 5.15, 6.1, 6.8 and 7.0, all 49,448 swapped marker pages (LZO-RLE, LZ4, Zstandard) decode to
  their fill-time SHA-256, and every swap entry equals the kernel's pagemap.
- On the default configuration of Ubuntu's `systemd-zram-generator` package, `linux.bash.Bash`
  recovers all 14 commands of an attacker session (stock: 0) and a YARA rule finds 4,006 hits in an idle implant (stock: 70).
- On stock Fedora 44 (kernel 6.19), a memfd-launched ELF, a deleted `/dev/shm` ELF and a tmpfs
  blob, 490 pages all in zram (pushed out by memory pressure and then a `memory.reclaim` write on
  the stager's unit), are rebuilt with SHA-256 equal to the staged files; stock Volatility gets 0
  of those pages right.
- 9,579 of 9,579 pages of 19 staged shmem files are rebuilt on three kernels (stock lists 0 of 10
  memfds), and 57,419 of 57,419 swapped pages are attributed to the right owner on seven images.

## Results at a glance

Same Volatility 3 2.28.2, same command; "stock" adds `--zram-disable`.

| What the investigator asks | Stock | With this entry | Ground truth (guest) |
|---|---|---|---|
| Attacker's bash history (sample D, the defaults of Ubuntu's `systemd-zram-generator` package) | 0 of 14 commands | 14 of 14, with timestamps | 14 typed |
| YARA rule on an idle implant (D) | 70 hits | 4,006 | 4,006 |
| `linux.proc.Maps --dump` of the implant: non-zero pages | 2,381 | 3,671 | 2,419 resident, 1,305 swapped |
| Fileless payloads on stock Fedora 44 (sample F; pages pushed out by `stress-ng`, then a `memory.reclaim` on the stager's unit): pages equal to the staged files | 0 of 490; memfd not listed | 490 of 490 | 490 staged, all in zram |
| A real red-team agent on the same stock Fedora 44 (sample M): the unmodified Merlin agent (GPLv3) run fileless from a memfd | memfd not listed; `proc.Maps --dump` does not reproduce it | rebuilt byte-exact, file SHA-256 equal to the real binary (3,073 of 3,095 pages from zram) | the real agent, SHA-256 `cee7b2ea…` |
| memfd, `/dev/shm` and tmpfs files on 6.1, 6.8, 7.0 | 0 of 10 memfds listed, 0 swapped pages | 9,579 of 9,579 pages, 7,971 from zram | fill-time SHA-256 |
| Swapped process pages, four kernels | unreadable | 49,448 of 49,448 | fill-time SHA-256 and pagemap |
| Owner of each swapped page | not available | 57,419 of 57,419 | marker PID and address, file and index |
| Side effects on an image without zram (37 stock plugins; that image is not in the download set) | | 37 of 37 identical | |

The bash history recovered from sample D (`linux.bash.Bash --pid 1436`, first rows; stock prints
none):

```
PID   Process  CommandTime                     Command
1436  bash     2026-12-10 16:22:07.000000 UTC  unset HISTFILE
1436  bash     2026-12-10 16:22:09.000000 UTC  id
1436  bash     2026-12-10 16:22:11.000000 UTC  whoami
1436  bash     2026-12-10 16:22:13.000000 UTC  part))
1436  bash     2026-12-10 16:22:13.000000 UTC  uname -a
1436  bash     2026-12-10 16:22:15.000000 UTC  cat /etc/passwd
...
1436  bash     2026-12-10 16:22:26.000000 UTC  redis-cli GET svc:billing:db_password
1436  bash     2026-12-10 16:22:28.000000 UTC  cd ~/.cache/.upd
1436  bash     2026-12-10 16:22:30.000000 UTC  UPD_CHANNEL=beta-7 nohup python3 ./updater.py >/dev/null 2>&1 &
```

Detail: the sample D rows and the side-effects row are in section 6.5, the Fedora row in 6.10,
the shmem files in 6.8, the process pages in 6.3 and the owners in 6.9. Section 8 walks through an
investigation with these plugins; section 7 lists what they cannot do; section 9 says why this
entry should win.

## 1 Introduction

Memory forensics has always lived with an asymmetry between what the operating system knows and
what the image contains. A page that the kernel has written to a disk swap device is named in the
process's page tables but its bytes are elsewhere, on a disk the analyst may not have imaged or
whose swap area is overwritten by the time it is collected. The working assumption, built into
Volatility's translation layers, is that a non-present page is simply not in the image.

That assumption is false on a growing share of Linux systems. zram [K-ZRAMDOC] is a block device
whose storage is compressed RAM. Used as swap, it turns reclaim into compression: the page leaves
the process's address space and reappears, compressed, a few kilobytes away in the same physical
memory. Fedora has configured swap on zram by default since Fedora 33 [FEDORA-ZRAM]; ChromeOS
and Android use zram as their swap mechanism [CHROMEOS-ZRAM] [ANDROID-MEM]; Pop!_OS, CachyOS and
Raspberry Pi OS (since its Debian 13 based release) enable it by default [POPOS-ZRAM]
[CACHYOS-ZRAM] [RPIOS-ZRAM]; Amazon Linux 2023 enables it on EC2 instances with less than 800 MB
of RAM [AL2023-ZRAM]; and the systemd `zram-generator` makes it a one-file configuration elsewhere
[ZRAM-GEN] (section 2.7). On these systems a memory image already contains the swapped pages; the
tools do not read them.

Which pages end up in zram is not random. Reclaim takes the least recently used anonymous memory
first, so the pages most likely to be compressed are those of processes that have been idle: an
interactive shell left open after the commands were typed, a daemon that loaded a credential at
start-up and has not touched it since, an implant sleeping between check-ins, and the top of every
long-running process's stack, where the kernel placed `argv` and the environment at `execve` time
and where they are read once and then left alone. These are the pages investigators look for.

The effect on existing plugins is concrete and silent. In Volatility 3 2.28.2:

- `linux.psaux.PsAux` reads the argument area (`mm->arg_start` to `mm->arg_end`) in one read and
  returns an unreadable value if any byte of it is invalid, with the source comment "partial values
  are invalid and misleading". A swapped argument page yields no command line.
- `linux.envars.Envars` checks `is_valid()` over the whole environment area first and extracts
  nothing if it fails; the debug message in the source names the cause: "Not mapped / swapped out".
- `linux.bash.Bash` scans the heap of each bash process for `#` timestamps and then for pointers to
  them. Heap pages in swap are skipped by the scanner, so history entries on those pages are
  missing from the output, with no indication that any were missed.
- `linux.vmayarascan.VmaYaraScan` reads each VMA with `pad=True` and scans the result: a swapped
  page is scanned as 4096 zero bytes. A rule that would match an implant's configuration on that
  page reports nothing, which is indistinguishable from a clean process.
- `linux.proc.Maps --dump` also reads with `pad=True`, so a dumped region contains zero pages
  where the process had data.

In each case the output looks complete. The analyst has no signal that a fraction of the address
space, often the fraction belonging to the most interesting processes, was compressed in the same
image.

On the scenario image of the evaluation (sample D) the loss shows in `linux.bash.Bash` (0 of 14 commands),
`VmaYaraScan`, `linux.proc.Maps --dump`, `linux.library_list.LibraryList` (78 lines stock, 313 with
the layer) and, for `(sd-pam)`, whose stack page was in zram, `linux.envars.Envars`. The `psaux`
and `envars` output of the three target processes did not change there, because their stacks
were still resident.

A second class of memory goes to zram by a different path. Files in tmpfs, in `/dev/shm` and
those created with `memfd_create` are shmem: RAM-backed, never written to a disk filesystem, and
for that reason a known place to stage payloads. MITRE ATT&CK lists Linux shared memory
directories under Fileless Storage (T1027.011) because files there "are mapped directly to RAM and
not stored on the disk" [MITRE-T1027-011]; BPFDoor copies itself into `/dev/shm` before it runs
[ELASTIC-BPFDOOR], and the PUMAKIT rootkit's loader writes its payloads to memfds
(`/memfd:tgt (deleted)`, `/memfd:wpn (deleted)`) and executes them from there [ELASTIC-PUMAKIT].
The technique is spreading: the 2026 QLNX and ShadowHS loaders run their payloads from memory
through memfds and `/proc/<pid>/fd/<fd>`, and Elastic's September 2026 detection guide states that
fileless execution on Linux "has moved from niche tradecraft into real-world intrusion chains"
[TM-QLNX] [CYBLE-SHADOWHS] [ELASTIC-FILELESS]; none of these reports mentions zram, and the link to
it is ours: a memfd's pages are shmem pages and are swapped like any other. When such a file sits idle, reclaim swaps its pages like any anonymous page, into zram, but the
swap entry is kept in the file's page cache index rather than in a page table (section 4.9). Stock
Volatility drops those entries, and its page cache plugins do not list memfds at all, so a payload
staged in RAM and then compressed is invisible twice over.

Richard and Case identified this problem in 2014 for Mac OS X and for Linux zswap, and built
Volatility 2 support that made compressed pages available to plugins [RC14]. Linux distributions
have since moved to a different design: zram rather than zswap as the default, zsmalloc rather than
zbud as the allocator, LZO-RLE, LZ4 and Zstandard rather than LZO, and a slot table whose layout has
changed several times. Volatility 3 has no support for any of it.

This work contributes:

1. **Every existing plugin reads zram.** A Volatility 3 translation layer for Linux zram swap on
   x86_64, installed by an automagic with no framework patch, so `bash`, `vmayarascan`,
   `proc.Maps --dump` and the rest see swapped pages unchanged (section 4). The 2014 Volatility 2
   work reached mapped pages through a rewritten `linux_dump_maps` (section 3).
2. **Fileless payloads in zram.** A reader for tmpfs, `/dev/shm`, memfd, SysV and shared anonymous
   files whose pages were swapped: found from the shmem superblocks and `shmem_swaplist` (stock
   Volatility does not list memfds at all) and rebuilt page by page, including the 2 MiB swap
   entries of 7.0 (sections 4.9, 6.8 and 6.10).
3. **Who owned each slot.** An owner index that traces used zram slots to a process and
   virtual address or to a file and page index, with the memory cgroup, and YARA over every slot
   with those owners (sections 4.10 and 6.9).
4. **A reader that does not guess.** Layouts from the ISF for kernels 5.15 to 7.x, every zsmalloc
   object verified against a kernel-written tag, a clean-room pure-Python LZO-RLE decoder, plugins
   that show the evidence behind each decoded page, and an evaluation against ground
   truth recorded inside the guest (sections 5 and 6).

## 2 Background

This section describes the path from a virtual address to the bytes of a page stored in zram, on
x86_64 with 4-level paging. Section 2.6 summarises what changes between kernel versions.

### 2.1 Swap entries in page table entries

When the kernel swaps out an anonymous page, it replaces the present PTE with a swap entry: a
non-present PTE that encodes a swap type (which swap area) and an offset (which page slot in that
area). The encoding is defined by preprocessor macros in `arch/x86/include/asm/pgtable_64.h`, so it
is not available from DWARF and therefore not in an ISF. At v6.8 [K-PGTABLE64]:

```c
#define SWP_TYPE_BITS        5
#define SWP_OFFSET_FIRST_BIT (_PAGE_BIT_PROTNONE + 1)
#define SWP_OFFSET_SHIFT     (SWP_OFFSET_FIRST_BIT + SWP_TYPE_BITS)

#define __swp_type(x)   ((x).val >> (64 - SWP_TYPE_BITS))
#define __swp_offset(x) (~(x).val << SWP_TYPE_BITS >> SWP_OFFSET_SHIFT)
#define __swp_entry(type, offset) ((swp_entry_t) { \
        (~(unsigned long)(offset) << SWP_OFFSET_SHIFT >> SWP_TYPE_BITS) \
        | ((unsigned long)(type) << (64-SWP_TYPE_BITS)) })
```

`_PAGE_BIT_PROTNONE` is bit 8 (it aliases the global bit), so the offset starts at bit 9 and the
type occupies the top five bits; the header's own comment draws the layout as
`| TYPE (59-63) | ~OFFSET (9-58) |0|0|X|X| X| E|F|SD|0|`. The offset is stored inverted. This is
the L1 Terminal Fault (L1TF) mitigation of 2018 (commit 2f22b4cd45b6, "x86/speculation/l1tf:
Protect swap entries against L1TF", first in mainline v4.19) [K-L1TF]: the CPU may speculatively
use the address bits of a non-present PTE, so the kernel arranges for them to point outside
populated memory. The type is not inverted. Bits 1 to 3 carry per-entry flags
(`_PAGE_SWP_SOFT_DIRTY`, `_PAGE_SWP_UFFD_WP` and `_PAGE_SWP_EXCLUSIVE`, reusing the RW, USER and
PWT bit positions) [K-PGTYPES] and belong to neither field.

Not every non-present PTE is a swap entry. The kernel's tests, which we reproduce exactly, are:
`pte_none` (the entry is zero apart from the accessed and dirty bits, which a Knights Landing
erratum may set), and `pte_present` (`_PAGE_PRESENT` or `_PAGE_PROTNONE` is set; `PROT_NONE`
mappings are present to the kernel although not to the MMU). A swap entry is neither. Its type may
also denote something other than a swap area. `MAX_SWAPFILES_SHIFT` is 5, and `MAX_SWAPFILES` is
32 minus the types reserved, depending on configuration, for device-private and device-exclusive
entries (4), migration entries (3), hardware poison (1) and PTE markers (1); those special types
occupy the numbers directly above `MAX_SWAPFILES` [K-SWAPH]. Only types below `nr_swapfiles` name
swap areas.

Two cases need a word. Shared memory and tmpfs pages are swapped through the page cache: the PTE
is cleared and the swap entry is stored as a value entry in the file's mapping
(`swp_to_radix_entry`, defined in `include/linux/swapops.h` and used in `mm/shmem.c`) [K-SWAPOPS]
[K-SHMEM]. The translation layer cannot reach them; a
separate reader does, from the file side (section 4.9). The other
case is not a gap: a transparent huge page mapped by a PMD has that mapping split into 4 KiB PTEs
when reclaim unmaps it (`TTU_SPLIT_HUGE_PMD` in `shrink_folio_list`) [K-VMSCAN], so the swap
entries of anonymous memory are always found at the PTE level.

### 2.2 Swap areas and the swap cache

`swap_info[]` is an array of `struct swap_info_struct *` indexed by swap type, with
`nr_swapfiles` entries in use. For a block-device swap area, `si->bdev->bd_disk` is the
`struct gendisk`; for zram, its `private_data` is the driver's `struct zram`, and `zram->disk`
points back to the same `gendisk`. Both symbols are static in `mm/swapfile.c` but appear in
`System.map`, which dwarf2json reads [DWARF2JSON].

Between swap-out and swap-in a page may also sit in the swap cache, which is keyed by swap entry.
At v6.8 it is a set of address spaces, one per 64 MiB of each swap area:
`swap_address_space(e)` is `&swapper_spaces[swp_type(e)][swp_offset(e) >> 14]` [K-SWAPH-MM]. From
6.18 the cache is a *swap table*: one entry per slot of a swap cluster (`SWAPFILE_CLUSTER`, 512
with `CONFIG_THP_SWAP`, else 256), each holding a folio pointer, a
shadow value or nothing (commit 8578e0c00dcf, Kairui Song) [K-SWAPTABLE]; from 7.1 an entry holds a
PFN instead of a pointer, `PFN << 2 | 0b10` under a 4-bit swap count, and the swap header slot
holds `SWP_TB_BAD` (commit 62629ae49baa) [K-SWAPTABLE71]. A folio pointer is 8-byte aligned, so
the two forms cannot be confused. zram changes how often the swap
cache matters. Its queue is flagged
synchronous, so its swap area gets `SWP_SYNCHRONOUS_IO` [K-SWAPFILE], and `do_swap_page` skips
the swap cache entirely when the entry has a single user: it allocates a fresh page, reads it
straight from zram and frees the swap slot [K-SKIPCACHE] [K-MEMORY]. The free reaches zram
through `swap_slot_free_notify`, which releases the compressed object [K-ZRAMDRV]. For a page
referenced by one PTE, then, the copy in zram is the only copy. Pages shared by several processes
(for example after `fork`) still go through the swap cache, and there the cached page, not the zram
object, is authoritative.

### 2.3 zram

A zram device (`struct zram`, defined in the zram module, `drivers/block/zram/zram_drv.h`) holds a
table of `struct zram_table_entry`, one per 4 KiB sector-page of the device, so the slot index is
the swap offset. Each entry holds a `handle` (a zsmalloc handle) and a word of `flags`. The low
`ZRAM_FLAG_SHIFT` bits of the flags store the compressed size; the bits above hold the members of
`enum zram_pageflags`, whose first member is defined as `ZRAM_FLAG_SHIFT` [K-ZRAMDRVH]. The shift
was 24 up to Linux 6.0 and is `PAGE_SHIFT + 1` (13) from 6.1 (commit f635725c3905, "zram: do not
waste zram_table_entry flags bits"). A slot is in one of these states:

- **same-filled** (`ZRAM_SAME`): the page consisted of one repeated machine word (zero pages are
  the common case). Nothing is allocated; the word is stored in the entry itself: in an `element`
  member that shares a union with `handle` up to 6.13, and in `handle` itself from 6.14, when the
  union was removed (commit b4444a849f18).
- **huge** (stored size equal to the page size, flagged `ZRAM_HUGE`): the page did not compress
  below a threshold and is stored uncompressed. The kernel's read path (`zram_read_from_zspool`)
  decides by the size alone, and so does the reader; the flag is only reported.
- **written back** (`ZRAM_WB`, since Linux 4.14 with `CONFIG_ZRAM_WRITEBACK`): the page was moved
  to a backing block device; the handle field then holds a block index on that device, not a
  memory object [K-ZRAMWB].
- **compressed**: the handle names a zsmalloc object holding the compressed stream; the algorithm
  is the device's primary algorithm, or from Linux 6.2 (with `CONFIG_ZRAM_MULTI_COMP`) one of up to
  three recompression algorithms, selected by two priority bits in the flags
  (`ZRAM_COMP_PRIORITY_BIT1/2`; commit 84b33bf78889) [K-MULTICOMP].
- **empty**: no handle and no same-filled flag.

Other flags (`ZRAM_IDLE`, `ZRAM_INCOMPRESSIBLE`, `ZRAM_UNDER_WB` until 6.12, `ZRAM_PP_SLOT` from
6.13, `ZRAM_LOCK` until 6.11, `ZRAM_ENTRY_LOCK` from 6.15) record policy or locking state and do
not change how the page is read. They do change the bit positions of every flag that follows them,
which is why the reader takes every flag value from the ISF rather than from a table.

The algorithm names live in `struct zram`: as `char compressor[]` up to Linux 6.1 and as
`const char *comp_algs[]` (primary first; `ZRAM_MAX_COMPS` entries, 4 with
`CONFIG_ZRAM_MULTI_COMP`, as on sample F's Fedora kernel, else 1, as on samples A, B and D) from 6.2 (commit
7ac07a26dea7, "zram: preparation for multi-zcomp support") [K-MULTICOMP].

### 2.4 zsmalloc

zsmalloc [K-ZSMALLOC] packs variable-sized objects into *zspages*: groups of one to several 4 KiB
physical pages, not necessarily contiguous, that serve one *size class*. The pool
(`struct zs_pool`) holds an array of `struct size_class` pointers; each class has an object
`size`, `objs_per_zspage` and `pages_per_zspage`. Objects are laid out back to back across the
zspage's pages, so an object may start near the end of one page and continue at the start of the
next page in the chain.

A handle is the address of a word that holds an encoded *object location*, `obj`. Reading an
object takes these steps (as in `zs_map_object` and, in later kernels, `zs_obj_read_begin`):

1. `obj = *(unsigned long *)handle`.
2. Decode the page frame number (PFN) of the zspage page that holds the object's first byte and
   the object index within the zspage. `_PFN_BITS` is `MAX_POSSIBLE_PHYSMEM_BITS - PAGE_SHIFT`.
   On x86_64, `MAX_POSSIBLE_PHYSMEM_BITS` is 52 when the kernel is built with
   `CONFIG_X86_5LEVEL` (the usual distribution configuration, and unconditional from 6.16, when
   that option was removed); without it, zsmalloc falls back to `MAX_PHYSMEM_BITS`, which is 46
   on a 4-level kernel [K-PGTABLE64TYPES] [K-5LEVEL]. That gives 40 or 34 PFN bits.
3. The `struct page` of that PFN (in the vmemmap array) holds a pointer to the `struct zspage`
   in `page->private`; the zspage's `magic` field must equal `ZSPAGE_MAGIC` (0x58) and its
   `class` field gives the size class.
4. The object starts at byte `(size * index) mod 4096` of that page. If it crosses the page end it
   continues at offset 0 of the next page, found through a `struct page` field: `page->freelist`
   up to 5.16, `page->index` from 5.17 (commit ffedd09fa9b0, "zsmalloc: Stop using slab fields in
   struct page", whose message notes that the two fields "are at the same offset in struct page"),
   and `zpdesc->next`, the same word, from 6.14.
5. In a normal class the object begins with an 8-byte header holding `handle | OBJ_ALLOCATED_TAG`,
   followed by the payload; `obj_malloc` has written the tagged handle there since at least 4.4.
   A *huge* class has one object per single-page zspage, no header, and the tagged handle is kept
   in the first page's descriptor instead (`page->index` up to 6.13, `zpdesc->handle` from 6.14).

The encoding of `obj` in step 2 has changed twice in the period we cover. These are macros, not
types, so they cannot come from the ISF. With 40 PFN bits:

| Name | Kernels | `obj` layout on x86_64 (40 PFN bits) | Source |
|---|---|---|---|
| V1 | up to 6.8 | `((pfn << 23) \| index) << 1` (`OBJ_TAG_BITS` = 1, `OBJ_INDEX_BITS` = 64 - 40 - 1) | `mm/zsmalloc.c` at v6.8 [K-ZSMALLOC] |
| V2 | 6.9 to 7.2 | `(pfn << 24) \| index` (no tag bit) | 26e93839d6d9, "mm/zsmalloc: don't need to reserve LSB in handle", Chengming Zhou [K-ZS-V2] |
| V3 | 7.3 and later | `(pfn << 24) \| (class << 15) \| index` (`ZS_OBJ_CLASS_BITS` = `CLASS_BITS + 1` = 9) | 9909b088b1f0, "mm/zsmalloc: encode class index in obj value for lockless class lookup", Wenchao Hao [K-ZS-V3] |

The 15 index bits of V3 are our arithmetic from the macros at master, not a value stated in the
source. The class bits exist only when the PFN shift leaves room for them (`#if BITS_PER_LONG >=
64 && ZS_OBJ_PFN_SHIFT >= ...`, else 0 class bits); on x86_64 the condition holds for every
allowed `CONFIG_ZSMALLOC_CHAIN_SIZE`. On a kernel built without `CONFIG_X86_5LEVEL` (possible before 6.16), the same formulas
apply with 34 PFN bits, so V1 has 29 index bits.

Separately, Linux 6.14 converted zsmalloc's use of `struct page` to a dedicated memory descriptor,
`struct zpdesc`, which overlays `struct page` field for field (series starting with f4e33d325fe6,
Alex Shi, with Hyeonggon Yoo) [K-ZPDESC]. Its fields map onto `struct page` as `next` and
`handle` (a union) on `index`, `zspage` on `private`, and `first_obj_offset` on `page_type`; from
6.16 the `index` word of `struct page` is named `__folio_index` (commit acc53a0b4c15). The bytes
in memory are unchanged by these conversions. What changes is the names in the debug information,
which matters to a reader that takes field names from the ISF.

### 2.5 Compressors

Up to 6.11 zram compresses through the kernel crypto API; from 6.12 it has its own compression
backends (commit 917a59e81c34, "zram: introduce custom comp backends API") [K-ZRAMBACKENDS]. In
both cases the stored object is the compressor's raw output with no length prefix; the compressed
length is in the slot flags.

- **LZO and LZO-RLE.** Plain `lzo` is an LZO1X-1 stream. `lzo-rle` was added by Dave Rodgman (Arm)
  in Linux 5.1 ("lib/lzo: implement run-length encoding", 5ee4014af99f) and made zram's default in
  the same release (ce82f19fd580) [K-LZORLE] [K-LZORLE-DEF]. The kernel's format document states:
  "Version 1 of LZO implements an extension to encode runs of zeros using run length encoding ...
  (v1 can correctly decompress v0 compressed data, but v0 cannot read v1 data)." A stream whose
  first byte is 17 and whose length is at least 5 bytes carries a version byte next; in version 1,
  the instruction `0001HLLL` with "distance = 0xbfff, i.e. H = 1 and the D bits are all 1" encodes
  a run of zeros of length `((X << 3) | LLL) + 4`, where X is a fourth byte [K-LZORST]. Zero runs
  are common in anonymous memory. A plain LZO1X decoder misreads such a stream, which is why a
  general-purpose LZO library is not sufficient.
- **LZ4 and LZ4HC.** A raw LZ4 block with no frame (`LZ4_compress_default` through the crypto API
  up to 6.11, `LZ4_compress_fast` in zram's own backend from 6.12), decoded with the uncompressed
  size known to be 4096 bytes [LZ4-BLOCK].
- **Zstandard.** A zstd frame (`zstd_compress_cctx`) [RFC8878].
- **Dictionaries.** From 6.12 the `algorithm_params` device attribute (commit 4eac932103a5) lets an
  administrator load a pre-trained dictionary for zstd (6a559ecd6e7e, 6.12) or, from the same
  patch series, lz4 (fb4f644ee8da). Pages
  compressed with a dictionary cannot be decoded without the dictionary bytes.
- **deflate** (raw deflate; zram backend from 6.12, commit 84112e314f69) and **842** are also
  selectable. `CONFIG_ZRAM_DEF_COMP` offers lzo-rle (the Kconfig default), lzo, lz4, lz4hc, zstd, deflate
  and 842 on current kernels.

### 2.6 What changes between kernel versions

Read from `drivers/block/zram/zram_drv.h`, `mm/zsmalloc.c` and `mm/swap.h` at each tag
(2026-12-11). Commits are named in sections 2.2 to 2.5.

| Item | 5.15 | 6.1 | 6.8 | 6.12 | 6.14 | 6.18 | master (7.4-rc) |
|---|---|---|---|---|---|---|---|
| `zram_table_entry` | `union {handle; element}`, `unsigned long flags` | same | same | union, `unsigned int flags`, `spinlock_t lock` | `handle` only, `unsigned int flags`, lock | `handle`, `unsigned long flags`, `lockdep_map` (6.15) | `handle`, union of `__lock` and `attr` (`u32 flags`) (7.0); `dep_map` dropped (7.3) |
| `ZRAM_FLAG_SHIFT` | 24 | 13 | 13 | 13 | 13 | 13 | 13 |
| Flags after the shift | LOCK, SAME, WB, UNDER_WB, HUGE, IDLE | same | + INCOMPRESSIBLE (6.2), COMP_PRIORITY_BIT1/2 (6.2) | LOCK removed | UNDER_WB removed, PP_SLOT added (6.13) | ENTRY_LOCK added (6.15) | same |
| Algorithm names | `char compressor[]` | same | `comp_algs[]` (6.2) | same | same | same | same |
| zsmalloc `obj` | V1 | V1 | V1 | V2 (6.9) | V2 | V2 | V3 (7.3) |
| Next page of a zspage | `page->freelist` | `page->index` (5.17) | same | same | `zpdesc->next` | same, on `__folio_index` (6.16) | same |
| Huge-object tag | `page->index` | same | same | same | `zpdesc->handle` | same | same |
| Swap cache | `swapper_spaces[]` | same | same | not checked | not checked | swap table | swap table, PFN entries (7.1) |
| Compression | crypto API | same | same | zram backends | same | same | same |

The reader takes struct layouts, the `enum zram_pageflags` values (including `ZRAM_FLAG_SHIFT`,
which is the value of the enumeration's first member in every version) and the presence or
absence of members from the ISF. Preprocessor macros are not in DWARF, so the following are
hard-coded, each with the value of the kernel source named (all files under `plugins/zram_support/`):

| Macro or encoding | Value | Kernel source | Repo file |
|---|---|---|---|
| x86_64 swap PTE (`SWP_TYPE_BITS`, `SWP_OFFSET_FIRST_BIT`, inverted offset) | 5 type bits at 59 to 63, offset from bit 9 | `arch/x86/include/asm/pgtable_64.h` (unchanged in mainline from 4.19 to master) | `swap_pte.py` |
| `MAX_POSSIBLE_PHYSMEM_BITS` | 52 with `CONFIG_X86_5LEVEL`, else `MAX_PHYSMEM_BITS` 46 | `arch/x86/include/asm/pgtable_64_types.h`, `sparsemem.h` | `kernel.py` |
| zsmalloc `obj` encodings V1, V2, V3 (section 2.4) | per table in 2.4 | `mm/zsmalloc.c` | `kernel.py` |
| `ZSPAGE_MAGIC` | 0x58 | `mm/zsmalloc.c` | `kernel.py` |
| `OBJ_ALLOCATED_TAG` | 1 | `mm/zsmalloc.c` | `kernel.py` |
| `ZS_HANDLE_SIZE` | 8 (`sizeof(unsigned long)`) | `mm/zsmalloc.c` | `kernel.py` |
| `PAGE_SHIFT` | 12 | `arch/x86/include/asm/page_types.h` | `kernel.py` |
| `__VMEMMAP_BASE_L4` | `0xffffea0000000000`, used only when the ISF has no `vmemmap_base` symbol | `arch/x86/include/asm/pgtable_64_types.h` | `kernel.py` |
| `SWAP_ADDRESS_SPACE_SHIFT` | 14 | `mm/swap.h` (v6.8) | `swapcache.py` |
| `SWAPFILE_CLUSTER` | 512 (`HPAGE_PMD_NR`) with `CONFIG_THP_SWAP`, else 256; taken from `struct swap_table` in the ISF when present | `mm/swap.h` (v6.18) | `swapcache.py` |
| XArray internal entries (low bits `10`, node above 4096, retry and zero entries 256 and 257) | | `include/linux/xarray.h` | `xarray.py`, `swapcache.py` |
| Generic `SWP_TYPE_SHIFT` | 58 (`BITS_PER_XA_VALUE` 63 minus `MAX_SWAPFILES_SHIFT` 5) | `include/linux/swapops.h` | `xarray.py`, `swapcache.py` |
| `ZRAM_COMP_PRIORITY_MASK` | 0x3 | `drivers/block/zram/zram_drv.h` | `zram.py` |
| `MINORBITS` | 20 | `include/linux/kdev_t.h` | `shmem.py` |
| 7.1+ swap table entry (`SWP_TB_PFN_MARK`, `SWP_TB_PFN_MARK_BITS`, `SWP_TB_COUNT_BITS`, `SWP_TB_BAD`) | `0b10` in the low 2 bits, PFN above, swap count in the top 4 bits (`min(4, BITS_PER_LONG - SWP_TB_PFN_BITS)` on x86_64), `~0UL << 3` | `mm/swap_table.h` (v7.1) | `swapcache.py` |
| swap cgroup id size (`MEMCG_ID_SIZE`) | 2 bytes (`unsigned short id`; two ids per `atomic_t` from 6.14) | `mm/swap_cgroup.c` | `owners.py` |

All are correct for the kernel versions this work covers. A change to the zsmalloc values would
make object verification fail (section 5.2) rather than return a wrong page; a change to the swap
PTE or swap entry encodings would not be detected.

### 2.7 Where zram is deployed

Each statement below is limited to what its source says (all checked 2026-12-11).

- **Fedora** made swap on zram the default in Fedora 33, initially "a size equal to 50% RAM, but
  capped to 4 GiB" [FEDORA-ZRAM]; Fedora 34 raised this to the size of RAM, capped at 8 GiB
  [FEDORA-ZRAM34]. Fedora sets the size through `zram-generator` and does not set an algorithm, so
  the kernel default applies; Fedora's kernel configuration selects `lzo-rle` [FEDORA-KCONFIG].
- **systemd zram-generator** [ZRAM-GEN] defaults to a device of `min(ram / 2, 4096)` MiB at swap
  priority 100, and leaves the algorithm to the kernel ("If unset, none will be configured and the
  kernel's default will be used").
- **ChromeOS** configures zram swap in its `swap_management` service, with a default device size
  of twice the memory size; writeback and recompression are enabled by default ("Start from M126,
  we enable recompression with lz4 as default compression algorithm") [CHROMEOS-ZRAM].
- **Android** documents zRAM as "a partition of RAM used for swap space. Everything is compressed
  when placed into zRAM" [ANDROID-MEM], and its platform documentation covers zram writeback and,
  from Android 17, a memory management daemon that configures zram [ANDROID-ZRAMWB] [ANDROID-MMD].
- **Pop!_OS** enables zram by default since January 2023 [POPOS-ZRAM]. **Bazzite** ships a
  `zram-generator` configuration with `zstd` and `zram-size = min(ram / 2, 16384)` [BAZZITE-ZRAM].
  Arch's `archinstall` offers zram swap with `zstd` [ARCHINSTALL], and Arch's kernel defaults to
  `zstd` [ARCH-KCONFIG].
- **CachyOS** (Arch based) ships a `zram-generator` configuration with `compression-algorithm =
  zstd`, `zram-size = ram` and `swap-priority = 100`, and a udev rule that sets `vm.swappiness` to
  150 and turns zswap off when `zram0` starts [CACHYOS-ZRAM].
- **Raspberry Pi OS** enables zram swap by default since the Debian 13 (trixie) based release of
  October 2025: "zram-swap is enabled by default in the released image. ... the default is a
  'zram+file' configuration" (Richard Oliver of Raspberry Pi, on the release post); the `rpi-swap` package sizes
  the device at `RamMultiplier=1`, at most `MaxSizeMiB=2048` [RPIOS-ZRAM].
- **Amazon Linux 2023**: "For instance types with less than 800 MB of RAM, AL2023 (as of AL2023.3
  or newer) will enable `zram` based swap by default", naming `t4g.nano`, `t3a.nano`, `t3.nano`,
  `t2.nano` and `t1.micro` [AL2023-ZRAM]. Larger instances do not get it.
- **Ubuntu** does not enable zram by default as of the 26.04 discussion [UBUNTU-ZRAM], where a
  participant wrote that "zram should not be in the picture" and Ubuntu's Raspberry Pi desktop
  images "will continue to use zswap"; Debian packages `zram-tools`. On these systems zram appears
  when an administrator configures it.

The kernel documents a default `vm.swappiness` of 60 and says that "for in-memory swap, like zram
or zswap ... values beyond 100 can be considered" [K-SYSCTL-VM]; CachyOS (150) and Pop!_OS (180,
in its zram script [POPOS-ZRAM]) push anonymous memory into zram harder than that default.

Most server distributions leave zram off: Ubuntu, Debian, and Amazon Linux 2023 above 800 MB. The
exception matters: the Fedora change covers "all Fedora editions and spins" [FEDORA-ZRAM], and the
Fedora 44 Cloud Base image, a server image, does ship with zram on: sample F is that image with
its zram configuration untouched (section 6.10). Elsewhere zram is the default on desktops,
laptops, Chromebooks, single-board computers, handheld PCs and phones, and one `zram-generator`
file turns it on anywhere else.

The kernel's default algorithm for a new zram device has been `lzo-rle` since Linux 5.1 (commit
ce82f19fd580, "zram: default to lzo-rle instead of lzo", Dave Rodgman), as a constant in
`zram_drv.c` [K-LZORLE-DEF]; since 5.11 a kernel build chooses it with `CONFIG_ZRAM_DEF_COMP`, and
distributions differ. Tooling may override it, and a device's `comp_algorithm` attribute can be
changed before the device is initialised. The kernel configurations of the systems above:

| System | Default algorithm | `CONFIG_ZRAM_MULTI_COMP` (recompression) | Writeback | Source |
|---|---|---|---|---|
| Fedora (rawhide) | lzo-rle (`CONFIG_ZRAM_DEF_COMP_LZORLE=y`) | y | `CONFIG_ZRAM_WRITEBACK=y` | [FEDORA-KCONFIG] |
| Arch Linux | zstd (`CONFIG_ZRAM_DEF_COMP="zstd"`) | y | `CONFIG_ZRAM_WRITEBACK=y` | [ARCH-KCONFIG] |
| ChromeOS | lz4 from M126 (`swap_tool.cc`) | recompression enabled by default | enabled by default | [CHROMEOS-ZRAM] |

No sample uses recompression or writeback (`CONFIG_ZRAM_MULTI_COMP` is not set on the four lab
kernels; sample F's Fedora kernel sets it, but no recompression algorithm is configured there; no
sample has a backing device), while both are in the default kernel configuration of Fedora and
Arch and enabled by default on ChromeOS. Those paths have not met a
real image (section 7.3). Compiled in is not the same as in use: on the stock
Fedora 44 Cloud image of sample F neither path is taken until an administrator configures it
(section 6.10).

## 3 Related work

**Richard and Case, "In lieu of swap" (DFRWS 2014)** [RC14]. The direct predecessor of this work
and the source of its central idea; it received the DFRWS 2014 best paper award [VF14]. For Mac
OS X the authors ported the WKdm compressor to Python and built `mac_compressed_swap` and a
modified `mac_dump_maps`. For Linux they analysed zswap ("compressed cache for swap pages", kernel
3.11 and later), which compressed pages with LZO into zbud-allocated storage in front of a disk swap
device and indexed them in a red-black tree per swap type. Their `linux_compressed_swap` plugin
reported statistics and extracted all compressed pages, and a rewritten `linux_dump_maps` looked up
each non-present PTE's (type, offset) in the zswap tree. They state the goal that "any plugin that
analyzes the address space of a process should encounter ... transparently, pages that are
currently not present but compressed". They measured their pure-Python WKdm at 390
operations per second on a Core i7, where one operation is the compression and decompression of a
4 KiB page, and concluded that "pure Python is a poor choice" for computationally intensive
analysis. The paper supports LZO only and does not mention zram or zsmalloc. Of the code, the Mac
plugin is in the archived Volatility 2 repository (`volatility/plugins/mac/compressed_swap.py`,
committed 2015-07-27); the `volatility/plugins/linux` directory there has the stock
`linux_dump_map`, with no zswap lookup in it, and no compressed-swap plugin, so the Linux plugins do not appear to have been released in the
public tree (checked 2026-12-11; other forks not checked) [VOL2].

**crash** [CRASH]. The kernel crash-dump analyser reads user pages swapped to zram in a vmcore.
Support was contributed by Zhao Qianli and committed in April 2020 (b12bdd36cf7c), extended to
x86_64 in May 2020 (3b0ab4634de8), reworked by Hatayama Daisuke in December 2020, and adapted to
zsmalloc and zram layout changes in 2023 (zsmalloc in 5.17 and 6.1, `comp_algs` in 6.2) and 2024.
A decompressor for LZO-RLE was added only in February 2024 (a584e9752fb2); before that crash
decoded plain LZO only, although LZO-RLE had been the kernel default since 5.1. `try_zram_decompress()`
in `diskdump.c` checks the swap cache, then the zram slot, reads the zsmalloc object and
decompresses it; on current master it accepts `lzo` and `lzo-rle` and rejects every other algorithm
with "only the lzo compressor is supported". crash is an interactive debugger for one kernel image
at a time; its zram path serves crash's own commands and has no equivalent of a process-wide
scanner or plugin ecosystem. The history of crash's zram code is also a record of how often the
kernel layout changed, which is the problem section 5.1 addresses.

**OpenLinuxAnalysisKit** [OLAK]. An open-source extension for crash (on GitHub since January 2024),
which its documentation shows on arm64 Android kernel dumps under `crash-android`. Its `lp zram`
command prints a range of virtual addresses from zram; `lp shmem` does the same for a shared
mapping whose pages were swapped (the documented example is a memfd, `memfd:jit-zygote-cache`);
and `lp core --zram --shmem` writes a core file of one process with those pages filled in. Its
commit log dates the zram decompressor (lz4, lzo) and the shmem command to March 2024. Reading
shmem pages back from zram is therefore not new with this entry. The differences are of setting
and reach: it works inside crash, not Volatility; its zram and shmem commands, in the documented
examples, take a range of virtual addresses; its README names no command that lists tmpfs or
memfd files which no process maps, or that names the owner of a zram slot; and it is shown on
arm64, where this entry reads x86-64. We know it from its documentation and commit log only: we
have not run it, and we have not read its source (GPL-3.0), so nothing here derives from it.

**TmpfsRecover** [TMPFSR] (concurrent work). Another entry to the 2026 contest, public since
2026-12-16, which we first saw on 2026-12-24, after the results of this paper (2026-12-11). As
its documentation describes it, it is a Volatility 3 plugin that recovers named files from
tmpfs: it walks linked regular files under reachable tmpfs mounts, reports for each byte range
where the bytes came from (resident page, hole, swap cache, zram) and withholds the whole-file
hash when bytes are missing. It decodes zram on five exact kernel builds, identified by banner
and build ID (one Debian 6.1 build and four 6.12 builds of Debian, Alpine and AlmaLinux); on
any other kernel it keeps to resident pages and holes. The two entries overlap on one case: a
named tmpfs file whose pages are in zram. They differ in where the decoding sits and in reach.
Here zram is decoded in a translation layer, so process memory and every existing plugin are
served, not the files of one plugin; shmem files are listed from the superblocks, so memfds,
unlinked files, SysV and shared anonymous memory are found without a name; zram slots are
traced to their owners; and layouts come from the ISF, checked on kernels 5.15 to 7.0, where
TmpfsRecover matches exact builds. It is stricter on one point: it accepts a hole only when the
file's page counts agree, a check this entry does not make; here a hole is an empty slot in a node
that was read and belongs to the file (section 7.2). We know it from its public documents only: we
have not run it and have not read its code.

**Windows compressed memory.** Windows 10 added a compressed store for memory pages. Østerud
decompressed such pages by brute force in a Volatility plugin, which placed second in the 2018
Volatility Plugin Contest [VPC18]. Stancill, Vogl and Sardar (FireEye FLARE) reverse engineered the
store and released Volatility and Rekall support in 2019, stating that "with the introduction of
Windows memory compression, both frameworks have been unable to read compressed pages" [FLARE19];
the work placed second in the 2019 contest [VPC19]. In Volatility 3, Windows pagefile support
exists, and paged-out and compressed-store pages are the subject of open work in 2026 (issue 2081,
pull requests 2080 and 2120) [VOL3-2080]. The problem is analogous to ours; the structures, the
compressor (Xpress) and the page-table encoding are unrelated.

**Smear and acquisition consistency.** Pagani, Fedorov and Balzarotti showed that memory images
taken by live acquisition tools are frequently inconsistent and that this affects analysis results
[PFB19]. zram adds a specific form of this problem, discussed in section 7.1.

**Android memory forensics.** Android's documentation describes zram as the swap mechanism its
memory management relies on [ANDROID-MEM]. We found no published paper that reads zram contents
from an Android memory image (searches for zram, zsmalloc and compressed-swap forensics, 2026-12-11);
the tools we know of that can are crash itself and its extension OpenLinuxAnalysisKit (both above).
The closest is Arshad et al. [ARSHAD21], who analysed "storage, zram (swap partition), and memory"
of rooted Android 10 phones after Tor sessions and found in zram "most of the websites/URLs and
domain names we visited ... most of the search queries we performed, and clipboard content from
Tor". They read zram live, as a block device through the running kernel, with a commercial tool
(MOBILedit Forensic Express); they did not decode zsmalloc objects from a RAM image. Their result
shows that zram holds evidence on a phone; this work reads it from the image, where no running
kernel is available to do the decompression. Other mobile-systems papers on zram concern
performance, not forensics.

**Volatility 3.** The framework already has swap plumbing for Windows: `Intel` layers declare a
`swap_layers` requirement, `WindowsMixin._translate_swap` maps pagefile entries to a configured swap
layer, and the `WinSwapLayers` automagic builds those layers from `--single-swap-locations`
[VOL3]. No Linux equivalent exists: a search of the 2.28.2 source for `zram`, `zswap`,
`swp_entry`, `swap_info` and `compressed_swap` finds nothing, and searches of the project's issues,
pull requests and commits for zram returned no results (2026-12-11). Earlier swap discussions
(issue 136, "SwapExceptions may actually be compressedmemory pages"; issue 820; pull requests 581
and 778) do not address Linux swap.

## 4 Design

### 4.1 Goals

1. **Transparency.** Existing plugins must see swapped pages with no change to the plugin and no
   new command-line step beyond putting the plugin directory on `-p`.
2. **No framework patch.** The entry must run on the released Volatility 3 (2.28.2) and on
   `develop` as installed, using only documented extension points.
3. **Report absent rather than guess.** Every byte returned must come from a kernel structure
   reached by pointers and checked; any page that cannot be produced exactly is invalid, as it
   would be without this work, and the reason is available to the analyst.
4. **Versions from data.** Struct layouts and enumerations come from the ISF; the macros that
   cannot are hard-coded and listed in section 2.6, and the zsmalloc ones are verified on every
   object at run time (section 5.2).

### 4.2 Overview

The layer graph after installation, for one zram swap area of type 0:

```
 process layers (one per task, built by plugins)        class: same as the kernel layer
        |  copy class and config of the kernel layer
        v
 kernel layer "layer_name"                               class: ZramIntel32e (all samples)
   |  present PTE                 |  swap PTE, type 0           or LinuxZramIntel32e
   v                              v
 memory_layer (ELF / raw)      "zram_swap0"              class: ZramSwapLayer
                                  |  reads struct zram, table, zs_pool, struct page
                                  v
                               "layer_name_zram_kernel"  class: stock class (plain copy)
                                  |
                                  v
                               memory_layer
```

Three components produce this graph.

### 4.3 `ZramSwapMixin`: translating swap entries

`ZramSwapMixin` overrides one method of an Intel 64-bit translation layer, `_translate`, and is
combined with the class the stacker built for the kernel layer, which it keeps
(`plugins/zram_support/layers.py`, `REPLACEMENTS`):

| Stock kernel layer class | Built by | zram class |
|---|---|---|
| `LinuxIntel32e` | `LinuxIntelStacker` (banner scan) | `LinuxZramIntel32e` = `ZramSwapMixin` + `LinuxIntel32e` |
| `Intel32e` | `LinuxIntelVMCOREINFOStacker` (any image with a VMCOREINFO note) | `ZramIntel32e` = `ZramSwapMixin` + `Intel32e` |

Keeping the class matters for one case: `LinuxIntel32e` (through `LinuxMixin`) treats a PTE with
`_PAGE_PROTNONE` set as present, while plain `Intel32e` tests the present bit only. Either way
`PROT_NONE` pages behave as in stock Volatility on the same image, because the mixin applies the
kernel's `pte_present` test (section 2.1) and never takes a `PROT_NONE` PTE for a swap entry.

`_translate` calls the parent; if the parent raises
`PagedInvalidAddressException` at the last level of the walk (the exception's `invalid_bits`
equals the page shift, 12), it decodes the faulting entry with the kernel's swap macros. Then:

- if the entry is not a swap entry (`pte_none`, or present), the original exception is re-raised;
- if a swap layer is configured for that type, the method returns
  `((offset << 12) | (address & 0xfff), 4096, swap_layer_name)`;
- if the type is a real swap area without a layer (a disk swap partition or file), it raises the
  framework's existing `SwappedInvalidAddressException` with the swap offset, so the analyst gets
  "swapped out" instead of a generic page fault;
- types at or above `nr_swapfiles` (migration, hardware poison, device and marker entries) re-raise
  the original exception unchanged.

Faults above the PTE level (a missing PMD or PUD) are never swap entries for anonymous memory and
take the stock path.

This mirrors how `WindowsIntel32e` resolves pagefile entries, and it is enough because of how
Volatility 3 builds everything else on `_translate`. `Intel._mapping()` turns each translation into
`(offset, length, mapped_offset, mapped_length, layer_name)` tuples and already accepts a layer name
other than the physical layer; `read()` and `scan()` read from whichever layer each chunk maps to.
So reads, `is_valid()`, and scanner-based plugins all see swapped pages through one override.

### 4.4 `ZramSwapLayer`: one swap area as an address space

`ZramSwapLayer` is a `DataLayerInterface` whose address space is the swap area in bytes: offset
`slot * 4096 + n` is byte `n` of the page stored in `slot`. Its configuration names the kernel
layer to read structures through, the kernel symbol table, the address of the `struct zram` and the
swap type. `read(offset, length, pad)` serves each page from an LRU cache of decoded pages
(default 4096 pages, 16 MiB) or decodes it:

- same-filled: repeat the stored word 512 times;
- huge: copy the 4096 stored bytes;
- compressed: read the zsmalloc object (section 5.2) and decompress it with the slot's algorithm;
  the output must be exactly 4096 bytes;
- written back, empty, or any decoding failure: raise `InvalidAddressException` (or return zeros
  only when the caller asked for `pad=True`, which is the framework's contract for every layer).

The swap cache comes first. Up to 6.17 the lookup is `xa_load` on the address space's XArray,
reimplemented one slot read per level (`xarray.load`): a sibling slot is replaced by the slot it
names, and retry and zero entries read as empty, never as a slot number. From 6.18 it is the swap
table entry of the slot's cluster, a folio pointer (6.18 to 7.0) or a PFN entry (7.1 and later),
accepted only when the folio's own `swap` field names the same swap type and covers the offset.
A folio found either way is used only if its `PG_uptodate` flag is set (the bit number comes from
`enum pageflags` in the ISF): during swap-in the kernel adds the folio to the swap cache before
the read into it completes, and such a folio does not hold the page yet, while the zram slot
still does. The layer then reads the slot instead and counts the folio (`SwapCache.not_uptodate`).

`is_valid()` answers from the swap cache and the slot table alone (state and algorithm
availability), without decompressing, so validity checks stay cheap. The price is that a
compressed slot whose zsmalloc lookup or decompression fails passes `is_valid()` and then raises
`InvalidAddressException` on `read()`; this never happened on the samples.

The swap layer reads kernel structures through a *plain* copy of the kernel layer, not through the
kernel layer it serves. Otherwise the kernel layer would depend on the swap layer and the swap
layer on the kernel layer, a cycle in the layer graph. Kernel structures are never swapped, so the
plain copy loses nothing.

### 4.5 `LinuxZramSwap`: installing the layers

The automagic runs at priority 45, after `LinuxSymbolFinder` (40) has attached the kernel symbol
table and before the module-level automagic (100). It is excluded for Windows and macOS. For each
translation layer requirement whose layer is a 64-bit Intel kernel layer with a Linux symbol table:

1. Read `swap_info[]` up to `nr_swapfiles`. A swap area is accepted as zram only if its
   `gendisk` is named `zram*`, its `private_data` points to a `struct zram`, and that structure's
   `disk` field points back to the same `gendisk`. The name alone is not trusted.
2. Add the plain kernel-layer copy (`<name>_zram_kernel`).
3. For each zram area, write a `swap_layers/swap_layers<type>` sub-configuration under the kernel
   layer's configuration path and construct a `ZramSwapLayer` there: the same configuration shape
   the Windows pagefile support uses.
4. Record `nr_swapfiles`, look up the zram class for the kernel layer's class (`LinuxIntel32e` to
   `LinuxZramIntel32e`, `Intel32e` to `ZramIntel32e`; any other class is left alone), set the
   configuration's `class` to it, remove the stock kernel layer and add the zram class under the
   same name and configuration path.

Because the name is unchanged, plugins, `volshell` and `--save-config` all find the new layer
where they expect the old one. Process layers inherit it with no further work:
`GenericIntelProcess._add_process_layer()` copies the parent layer's configuration, changes
`page_map_offset`, and instantiates `parent_layer.__class__`, so every process layer any plugin
builds has the kernel layer's zram class and the same swap layers.

Two practical details. First, every sample in section 6 is a QEMU `dump-guest-memory` ELF core
with a VMCOREINFO note, which `LinuxIntelVMCOREINFOStacker` in 2.28.2 stacks as plain `Intel32e`.
Every evaluated number therefore came from `ZramIntel32e`, for the kernel layer and for every
process layer, as the result files record (`kernel_layer_class` and `process_layer_class` in
`results/check_truth_*.json`); `LinuxZramIntel32e` is covered by the unit tests of
`tests/test_layers.py` on a synthetic kernel. Second, `--zram-disable`
(`BooleanRequirement`) leaves the stock layer in place, which gives the "before" view of any
plugin with the same command. Any exception during installation is logged as a warning and the
stock layer is kept, so the automagic can never make a plugin fail that would otherwise run.

### 4.6 Plugins

The layer is what every existing plugin gains; the plugins make it inspectable and add the two
views no page table gives, shmem files and slot owners. All use typed TreeGrid columns, return `BaseAbsentValue` subclasses for missing values,
and write files only through `self.open()` under `--dump`.

| Plugin | One row per | Purpose |
|---|---|---|
| `linux.swap.Areas` | swap area in `swap_info[]` | type, `swap_info_struct` address, device, file, whether zram, `struct zram` address, priority, pages, used pages, flags |
| `linux.zram.Devices` (2.0.0) | zram device | swap type, device, `struct zram` address, disk size, primary algorithm, one column per recompression priority (1 to 3), slots, pages stored, same-filled, huge, written back, compressed bytes, pool pages |
| `linux.zram.Pages` | swapped PTE of each selected process | PID, command, virtual address, swap type and offset, slot state, algorithm, compressed size, handle, object PFN and index, obj encoding, SHA-256 of the decoded page; `--dump` writes each page |
| `linux.zram.Coverage` | process | resident, swapped, recovered (and of those compressed, same-filled, huge), in swap cache, zram unreadable, disk swap, special swap entries, other non-present, recovered as a percentage of swapped |
| `linux.zram.Slots` (2.0.0) | used zram slot, independent of processes | swap type, device, slot, state, algorithm, compressed size, handle, SHA-256; owner kind, PID, command, virtual address, inode, file, file page, cgroup (section 4.10); `--dump`, `--no-owners` |
| `linux.zram.YaraScan` | YARA hit in a used slot, per owner | the stock `yarascan` options; the owner columns of `Slots`, with the hit's own virtual address for a process owner |
| `linux.zram.ShmemFiles` (2.0.0) | regular file on any shmem superblock, plus a child row per further holder | superblock, mount point, inode, kind (tmpfs file, memfd, SysV shm, shared anonymous), path, unlinked, size, pages resident / swapped / recovered / in swap cache / unreadable, holes, on `shmem_swaplist`, holder PID, SHA-256 of the rebuilt file; `--dump`, `--pid`, `--path`, `--swapped` (section 4.9) |
| `linux.zram.ShmemPages` (2.0.0) | page of those files, or lost part of a page index | index, source (resident, zram, swap cache, disk swap, unknown swap type, unreadable, index unreadable), XArray entry order, swap type and offset, PFN, SHA-256 |

The counters of `linux.zram.Devices` are read from the device's own statistics in `struct zram`
and from the zsmalloc pool, the same counters the kernel reports in `mm_stat`, so a comparison
with the guest's `mm_stat` checks that the structures were found and read correctly. On all 13
devices of samples A to D and J they are equal (section 6.3).

Each column holds one typed fact: a list such as the recompression algorithms or the holders of
a file becomes several columns or child rows, never a joined string. Selecting rows by value is
left to the framework's `--filters`; the only selection options are those that skip work:
`--pid` on the process plugins, `--no-owners`, and `--pid`, `--path` and `--swapped` on the shmem
plugins, which are decided from the inode before any of its pages is read or decompressed. Dumped files are named through the framework's `sanitize_filename`, and
the "File output" column reports the name the file handler kept.

Everything the plugins share is a classmethod of one versioned class,
`zram_support.utilities.ZramUtilities` (1.0.0), taking the context and the kernel module name
first, as upstream's `LinuxUtilities` does: the zram devices and swap layers of a kernel, the
pages of a task with their mapping kind, the shmem reader and holders, the owner index and the
owner of a slot. Every `linux.zram` plugin declares a `VersionRequirement` on it, so another
plugin can do the same and a change of any signature is a major version.

`Pages` carries the raw evidence (handle, PFN, index, encoding) so that any decoded page can be
re-derived by hand in `volshell`. `Slots` is the process-independent view, the counterpart of the
2014 `linux_compressed_swap`, and with the owner index it also says whose page each slot is.

### 4.7 Why no framework patch

The clean upstream design would be a Linux equivalent of the Windows code: a `LinuxMixin` swap
translation and a `LinuxSwapLayers` automagic. We did not need it because three properties of
Volatility 3 already give an extension everything required: translation layers are looked up by
name, so a layer can be replaced in place; process layers copy their parent's class; and
`_mapping()` accepts translations into any layer. The cost is one mixin over two framework classes
and a layer replacement inside an automagic. Neither is done through public interfaces alone,
and the framework surface the code depends on is listed here so a maintainer can judge it:

- the mixin overrides `_translate` and calls `_translate_entry`, `_page_is_valid` and
  `_page_size_in_bits` of the Intel class it extends (protected members, used as a subclass, as
  `WindowsMixin` does);
- the automagic copies the replaced layer's `_metadata`, so metadata a stacker passed in (such as
  `os`) survives the replacement; the public `metadata` property would also fold in the
  dependencies' metadata;
- after installing, the automagic empties the symbol space's resolved-type cache by removing and
  re-appending every symbol table in its original order (`SymbolSpace.remove` and `append`,
  public methods). Reading `swap_info[]` and `struct zram` resolves those types and everything
  they reach, and the symbol space keeps resolved templates for good, so a plugin that sets its
  own object classes later (such as `linux.ip` with `NetSymbols.apply`) would otherwise get plain
  structures and fail. Discovery and the reset together cost between 1 and 2 s per run (section
  6.6); the reset's risk is that any template another
  automagic resolved before priority 45 is rebuilt on next use, which is the state the framework
  is in before any type is read.

If the maintainers prefer the mixin design, the code moves upstream with the same requirement
names (`swap_layers`) the Windows layers already use, and these three points go away.

### 4.8 Failure handling

The layer can only add readable pages; it never changes the bytes of a page that was readable
before. Where it cannot produce a page, the behaviour is the stock behaviour: an
`InvalidAddressException` from `read()`, `False` from `is_valid()`, zeros under `pad=True`. The
reason is kept: `linux.zram.Pages` shows each slot's state (compressed, same-filled, huge, written
back, empty, zsmalloc error, decompression error, codec unavailable), and the layer logs the cause
at debug level. No value is inferred from neighbouring data, and no page is located by scanning.

### 4.9 Shmem, tmpfs and memfd files

**Where the swap entry is.** A shmem inode (`struct shmem_inode_info`, which embeds the VFS inode)
keeps its pages in `i_mapping->i_pages`, an XArray indexed by page index [K-SHMEM] [K-XARRAY].
A slot holds either a pointer to a resident folio or, once the page has been swapped, a *value
entry*: `xa_mk_value(swp_entry.val)`, the swap entry shifted left by one with the low bit set.
In that word the type is the top 5 bits of the 63-bit value (`val >> 58`) and the offset the rest,
an encoding that differs from the PTE's (no inversion, no flag bits) and is the same on 6.1, 6.8
and 7.0. The process's PTE for a mapped shmem page is simply cleared at swap-out, so neither the
translation layer of section 4.3 nor `/proc/PID/pagemap` sees it: on the 7.0 probe image the guest's
pagemap reported every page of the fully swapped, mapped memfd as neither present nor swapped.

**Large entries.** A folio of order *n* occupies 2^*n* consecutive indices: the first holds the
entry, the others hold *sibling* entries (internal entries `(slot << 2) | 2`) that point back to
it, and an order-9 entry sits in a node of shift 6 with seven siblings. Resident large folios
appear this way from 5.17 on [K-MULTIINDEX]; 5.15 and 5.16 store one order-0 entry per page, all
pointing at the head page, so the page's place in the folio is its index minus the head's
`page.index`. Swapped ones differ too: on 5.15, 6.1 and 6.8, `shmem_writepage`
splits a large folio before swap-out, so every value entry has order 0; on 7.0, `shmem_writeout`
swaps the folio whole when `CONFIG_THP_SWAP` is set (as on Ubuntu) and the folio does not cross
`i_size`, leaving one value entry of the folio's order whose page *j* is at swap offset + *j*
[K-SHMEM70]. Stock Volatility 2.28.2 handles neither: `XArray.get_entries` keeps only entries
with both tag bits clear, which drops every value entry; `inode.get_pages()` returns nothing for an
inode whose `nrpages` is 0, which is every fully swapped file; and the walker, which derives the
tree height from the root, treats a sibling slot above the last level as a node and aborts the
inode ("Invalid cached page"), even for a resident huge file.

**Walking.** The reader has its own XArray walker that yields (index, order, entry) for every
canonical entry: it keeps value entries, folds sibling slots into the order of the entry they
follow and reads zero entries as empty. It checks that each child node's shift is one level below
its parent and that each node's `array` field names the file's own XArray. The second check is for
smear: the kernel zeroes the slots of a node it frees, so a stale pointer to one would read as 64
empty slots. A node that is unreadable or fails a check loses only its own subtree, and the walker
yields that range as *lost*. So are sibling slots beyond a power of two: the kernel writes an entry's
slots one by one, and an image can catch it half way. Page *j* of a folio
entry is `struct page` + *j*; page *j* of a value entry is read through the `ZramSwapLayer` of the
entry's swap type at offset + *j*, which consults the swap cache first (section 4.4). A type
without a zram layer is reported as disk swap (below `nr_swapfiles`) or as an unknown swap type. An
empty index below `i_size` is a hole, written as zeros and counted. The pages of a lost range are
counted as unreadable, never as holes: the file's SHA-256 is withheld and a warning names the file
(section 7.2). `--dump` writes resident and recovered pages in place, zeros for the rest, and cuts
the file at `i_size`.

**Finding the files.** Every shmem superblock is on `super_blocks` with `s_type ==
&shmem_fs_type`; its `s_inodes` list holds every inode, resident or not. That includes the
kernel's internal mount `shm_mnt`, where memfds, SysV shared memory and shared anonymous mappings
live and which no mount namespace shows; any walk that starts from mounts, as stock
`linux.pagecache.Files` does, misses them. Inodes that hold swap are also on `shmem_swaplist`,
which the reader adds as a second source, so an inode that holds swap is found even if it is
missing from the superblock list; the `swaplist` member is a direct field on 6.1 and sits
two anonymous unions down on 6.8 and 7.0, so it is located by searching nested anonymous members.
A file's path comes from its first dentry alias up to the superblock root, prefixed with the mount
point from `linux.mountinfo`. tmpfs inode numbers restart at 2 on every mount, so files are keyed
by inode address, not number. memfd, SysV and shared anonymous names come from the pseudo dentry
on `shm_mnt` (`memfd:<name>`). Holder PIDs are the processes with the file in their fd table or
mapped through a VMA.

### 4.10 Slot owners and cgroups

`SlotOwnerIndex` is built once per run and maps (swap type, offset) to a list of owners:

- **Processes.** One pass over every task with an `mm`, each `mm` once (threads share it), over
  every VMA, classifying each PTE as in `linux.zram.Pages`. Owner: PID, command and virtual address.
- **shmem files.** Every value entry of every shmem file from section 4.9, page *j* of a large
  entry included. Owner: inode, path and file page index.

A slot with several owners (a swapped page shared copy-on-write after `fork`) gets one row per
owner. A slot with none is labelled `swap cache only` when the swap cache explains it, `swap
header` for slot 0 (where `mkswap` writes the header), and `unattributed` otherwise.

**cgroup.** At swap-out the kernel records the memory cgroup id of each swapped page in
`swap_cgroup_ctrl[type]` [K-SWAPCGROUP]. The layout changed in 6.14. Up to 6.13, `map` is an array
of `struct page *`, each page holding 2,048 16-bit ids: the id of slot *o* is at page `map[o /
2048]`, byte `(o % 2048) * 2`, reached through the page's physical address. From 6.14, `map`
points to one virtually contiguous array of `struct swap_cgroup { atomic_t ids; }`, two 16-bit ids
per entry, so the id of slot *o* is the u16 at `map + 2 * o`. The id is mapped to a `mem_cgroup`
through `mem_cgroup_idr` (an IDR, index plus `idr_base`) on 5.15, 6.1 and 6.8, through `mem_cgroup_ids` on
Fedora's 6.19 and through the XArray `mem_cgroup_private_ids` on 7.0 [K-MEMCG]; the candidate is
accepted only if its own `id` field equals the id, and the path is built from
`css.cgroup->kn` up the `kernfs_node` parents (`parent`, or `__parent` on 7.0). The cgroup is
read for every used slot, with or without the owner walks (`--no-owners`). The cgroup column
works on 5.15 to 7.1 only: 7.2 removed `mm/swap_cgroup.c` and `swap_cgroup_ctrl` (commit
4e8e1c498de9, Kairui Song, "mm/memcg: remove no longer used swap cgroup array"; the id now lives
in the swap cluster records) [K-SWAPCGROUP-RM]. Without the `swap_cgroup_ctrl` symbol the reader
reports the column as not available.

**YARA over slots.** `linux.zram.YaraScan` takes the stock `yarascan` options, decodes each
readable slot and scans it as one 4 KiB buffer, then prints each hit once per owner, with the
hit's own virtual address for a process owner. Because slots are scanned one at a time, a string
that spans two swapped pages is not found; `tools/check_yara.py` counts such cases.

## 5 Implementation notes

### 5.1 Symbols and version detection

zram is a module on common distribution kernels (`CONFIG_ZRAM=m` on Ubuntu), so `struct zram`,
`struct zram_table_entry` and `enum zram_pageflags` are not in `vmlinux` debug information.
dwarf2json can merge a module's types into the kernel ISF:
`dwarf2json linux --elf vmlinux --elf-types zram.ko --system-map System.map`. On Ubuntu the
module's debug file is in the same `-dbgsym` package as `vmlinux`. zsmalloc is built in there
(`CONFIG_ZSMALLOC=y`), so `zs_pool`, `size_class` and `zspage` come from `vmlinux`. On Debian 12
zsmalloc is a module too (`CONFIG_ZSMALLOC=m`), so the ISF for sample C merges the types of both
`zram.ko` and `zsmalloc.ko`, taken from the `-dbg` package. If the ISF has
swap areas but no zram types, the automagic logs one line with the command above and stays off.

Version-dependent facts are resolved in this order:

1. From the ISF, by presence: `comp_algs` versus `compressor`; `flags` directly in the entry or
   inside an `attr` member; `element` versus `handle` for same-filled words; whether `zspage` has a
   `huge` bit; which of `index`, `__folio_index` or `freelist` is the next-page link.
2. From the ISF, by value: every flag bit from `enum zram_pageflags`, and `ZRAM_FLAG_SHIFT` as the
   value of its first member.
3. From the banner, only to order guesses: the kernel version selects which zsmalloc `obj`
   encoding to try first. It never decides the answer.

### 5.2 Verifying the zsmalloc encoding on every object

Because the `obj` encodings are macros, a reader that picks the wrong one gets a plausible PFN and
reads the wrong bytes. The reader therefore checks every object it reads against data the kernel
wrote for that object:

- the zspage behind the decoded PFN must carry `ZSPAGE_MAGIC`;
- with the V3 encoding, the class index in `obj` must equal the zspage's class;
- the object index must be below `objs_per_zspage`;
- a normal object's 8-byte header must equal `handle | OBJ_ALLOCATED_TAG`; a huge object's tag
  in the page descriptor must equal the same value.

The handle is the address of a kernel allocation, so the header check ties the bytes to the slot
that references them: a wrong decoding would have to land on a zspage with valid magic, at an
object whose header happens to equal a specific 64-bit kernel address. Encodings are tried in the
version-preferred order; the first that verifies is moved to the front for the rest of the run,
and the encoding that matched is recorded with each page.

### 5.3 Decompressors

- **LZO and LZO-RLE**: pure Python, written from `Documentation/staging/lzo.rst` [K-LZORST], the
  kernel's description of the stream format as its decompressor understands it, which documents
  both bitstream versions and the zero-run instruction. No LZO implementation's source was used;
  `python-lzo` and the kernel's C code are GPL-licensed and the entry is under the Volatility
  Software License. Every read is bounds-checked in the manner of `lzo1x_decompress_safe`; the
  stream must end with the end-of-stream instruction and contain no trailing bytes, and the output
  must be exactly 4096 bytes.
- **LZ4 / LZ4HC**: the `lz4` package when installed, otherwise a pure-Python block decoder written
  from the LZ4 block format description [LZ4-BLOCK]; the two are cross-checked in the tests.
- **Zstandard**: the `zstandard` package, or `compression.zstd` on Python 3.14 and later. A frame
  whose header names a dictionary ID is reported as unsupported rather than attempted; a frame
  made with a raw-content dictionary has ID 0 and fails as a decompression error (section 7.2).
- **deflate**: the standard library's `zlib` in raw mode.
- **842**: reported as unsupported.

The codec tests use vectors produced by the compressors that write real zram objects: the
kernel's own `lib/lzo` compressor built in user space (so the LZO-RLE vectors are byte for byte
what zram stores), `liblzo2` at two levels, and the `lz4` and `zstandard` libraries, over page
kinds that exercise literals, back-references, overlapping copies and zero runs: 62 pages, each
compressed by eight sources (kernel LZO, kernel LZO-RLE, liblzo2 at levels 1 and 999, LZ4, LZ4HC,
Zstandard, deflate), 496 streams in all, of which 248 are LZO or LZO-RLE.

### 5.4 Performance

Decompression happens only when a plugin reads a page; nothing is decoded at installation. Slot
lookups read the zram table entry, `struct page` words and zspage bitfields directly at offsets
taken once from the ISF, with caches, and decoded pages are kept in an LRU. Measured in WSL 2
(Ubuntu 24.04, 8 virtual cores of a 13th Gen Intel Core i5-13420H laptop CPU, Python 3.12.3) on 48 test-vector pages
(14 for the text-and-heap row), two seconds per decoder (`tools/bench_codecs.py`), pages per second:

| Decoder | Pages/s |
|---|---|
| LZO-RLE, pure Python, all page kinds | 7,641 |
| LZO-RLE, pure Python, text and heap pages only | 3,131 |
| LZO, pure Python | 7,408 |
| LZ4, pure-Python fallback | 5,390 |
| LZ4, `lz4` package | 360,677 |
| Zstandard, `zstandard` package | 78,049 |
| deflate, `zlib` | 44,201 |

End to end, through the process layer that Volatility builds and including the page-table walk,
`tools/check_truth.py` reads swapped pages cold at 2,560 pages per second on sample A, 1,971 on B,
4,393 on C and 4,360 on J in the latest run (`results/check_truth_A-6.8.json`, `check_truth_B-7.0.0-43.json`,
`check_truth_C-6.1.json`, `check_truth_J-5.15.json`). These figures are indicative
only: they depend on what the host has cached, and the same reader measured between 2,130 and
3,800 pages per second on A in other runs (2,130 in the earlier run
`results/check_truth_A.json`; 3,800 in `results/perf_review_fixes.json`, which also holds 2,607, 3,406
and 3,673). For comparison, Richard and Case measured
390 pure-Python WKdm operations (one compression plus one decompression of a 4 KiB page) per second
in 2014 [RC14]; the figures are not directly comparable.

## 6 Evaluation

### 6.1 Questions

1. **Correctness.** For every page of a known process, does the extended layer return exactly the
   bytes the process wrote, whether the page is resident or in zram, on each supported kernel?
2. **Agreement with the kernel.** Does the swap entry decoded from each PTE equal the one the
   kernel reports through `/proc/PID/pagemap`?
3. **Effect on investigations.** On a realistic image, what do existing plugins report with and
   without the layer?
4. **Cost.** How much slower are plugins with the layer installed?
5. **A distribution as shipped.** Does it work on a distribution's own image with the zram
   configuration that image ships, on a staging pattern real malware uses (section 6.10)?

### 6.2 Samples and ground truth

All images come from a disposable QEMU/KVM guest with 2 GiB of RAM and two virtual CPUs, on a
host without LA57 (so 4-level paging), dumped with QMP `dump-guest-memory` [QEMU-DUMP], which
pauses the guest for the duration of the dump; the image is therefore consistent (no smear). Each
sample ships with its ISF (vmlinux plus zram module types), its ground-truth folder and SHA-256
sums, at <https://github.com/AbrahamPaulJ/zram-vol3/releases/tag/samples-2026-12>; file names, compressed sizes and the expected `check_truth.py` output of each are in
`docs/samples.md`.

| Sample | Kernel | zram configuration | Purpose |
|---|---|---|---|
| A | Ubuntu 24.04, `6.8.0-147-generic` | three 1 GB devices: lzo-rle, lz4, zstd; equal priority | lab: V1 encoding, `comp_algs`, `swapper_spaces` |
| B | Ubuntu 24.04 HWE, `7.0.0-43-generic` | as A | lab: V2 encoding, `zpdesc`, `handle` plus `attr` union, swap table |
| C | Debian 12, `6.1.0-58-cloud-amd64` (6.1.194-1) | as A | lab: `char compressor[]`, V1, zsmalloc as a module |
| J | Ubuntu 22.04 (stock cloud image, GA kernel), `5.15.0-203-generic` | as A | lab: the 5.15 slot layout, V1, zsmalloc built in |
| D | Ubuntu 24.04, `6.8.0-147-generic` | Ubuntu's `systemd-zram-generator` package defaults: one device, lzo-rle, 983.5 MiB | scenario |
| U3 probe 6.1 | Debian 12, `6.1.0-58-cloud-amd64` | one 1 GB device, lzo-rle | shmem files and slot owners (section 6.8) |
| U3 probe 6.8 | Ubuntu 24.04, `6.8.0-147-generic` | as above | as above |
| U3 probe 7.0 | Ubuntu 24.04 HWE, `7.0.0-43-generic` | as above | as above, and 2 MiB swap entries |
| F | Fedora 44, `6.19.10-300.fc44.x86_64` | Fedora's `zram-generator-defaults`: one device, lzo-rle, 1.9 GiB | scenario: fileless staging on a stock distro (`results/fileless_F-fedora44.json`) |
| M | Fedora 44, `6.19.10-300.fc44.x86_64` | as F | scenario: a real red-team agent (Merlin, GPLv3) run fileless from a memfd, recovered byte-exact from zram (`results/merlin_M-fedora44.json`) |

| Sample | Image bytes | SHA-256 |
|---|---|---|
| A | 2,164,459,643 | `884503350cc40b2cc9f7f5abf50dac88d03a3b73b9bf5239acf2692d5e97d875` |
| B | 2,164,459,643 | `d3ce568125f75a02ba148e64e2943f8fc33bb540882843dc6c1ada0d5a3672c8` |
| C | 2,164,394,051 | `256beec2f22394618312ca9df33d1921a81484b915014dd2c0f119980b8cce14` |
| D | 2,164,459,643 | `ec6f439ba83c345febd7ac64c10dcf0ecbf2dc9cd28b95f9231620be18fbb017` |
| U3 probe 6.1 | 2,164,394,051 | `56acca707c62452942fc515c9e49b7a39b8da73dc40d90ea6b9091d92181a5c1` |
| U3 probe 6.8 | 2,164,459,643 | `23578a2cf514cb12439b1d0893ce64c9f309233378990648119067b38ddb850b` |
| U3 probe 7.0 | 2,164,459,643 | `9f471b5cdada3e732a231a267fa726b4ab82f882877d0b4c91d862e758fd2239` |
| F | 2,164,459,643 | `b244d283e203d4799153f8814fcc3d7f551f9bbe0e34632b4557d7564de5f2b7` |
| M | 2,164,459,643 | `5bd2974b1bf90297e4b5a38813f3bd0d834a851b785fc53427ac0cc7cc57a842` |
| J | 2,164,459,643 | `920b4f776eb571c17064fe5686f88c3029ea69f18ae7e10d3e1ad85cf7631401` |

The current Ubuntu HWE kernel when B was made was 7.0.0-44, for which no debug symbol package had
been published yet, so B uses 7.0.0-43. None of the four lab kernel builds sets
`CONFIG_ZRAM_MULTI_COMP`, so recompression could not be exercised on a real image; the
recompression priority bits are zero in every sample and that path is covered by unit tests only.
Fedora and Arch build their kernels with it (section 2.7).

Lab samples (A, B, C, J) are made the same way:

1. Set up zram swap with one device per algorithm, all at the same priority, so the kernel
   distributes slots across them; disable disk swap; set `vm.swappiness=200`.
2. Start a marker process in its own systemd service (`zmarker.service`). It maps 16,384 anonymous pages (64 MiB) and
   fills page `i`
   by kind `i mod 4`: text with a per-page header naming the run, PID and index (compressible);
   random bytes (incompressible, stored huge); one repeated 8-byte pattern (same-filled); half zero,
   half text (exercises LZO-RLE zero runs). It records the SHA-256 of every page **at fill time**.
   Pages are never read again inside the guest: reading a swapped page would fault it back in.
3. Push part of the marker into zram with the cgroup v2 `memory.reclaim` interface on the
   marker's service [CGROUP2] (58 MiB requested), leaving about a quarter resident so both paths
   are tested. Kernel 5.15 has no `memory.reclaim`, so for J the service's `memory.high` is lowered
   until the service is under it, then restored.
4. Immediately before the dump, record `/proc/PID/pagemap` for the marker's range (present bit,
   swapped bit, swap type and offset; reading pagemap does not fault pages in) [K-PAGEMAP]; after
   the dump, read it again and confirm that no entry changed.
5. Dump with QMP.

`tools/check_truth.py` then builds the marker's process layer through the normal automagic and,
for every page, compares the decoded swap entry with pagemap and the SHA-256 of a 4096-byte read
with the fill-time hash. The pass bar is every page. A mismatch is treated as a bug to fix, not as
an error rate to report.

Sample D is built to resemble a real incident rather than a test: zram configured by
`zram-generator` with the Ubuntu package's own default configuration (`vm.swappiness` left at 60),
an SSH login session whose interactive bash received 14 attacker-style commands two seconds apart
(starting with `unset HISTFILE`, with `~/.bash_history` removed beforehand, so the heap is the only
record), a benign stand-in "implant" started from that session that builds a command-and-control
URL and key at run time and keeps them in its heap, and `redis-server` holding a planted
credential. After 60 s idle, two 20 s bursts of `stress-ng --vm` push idle memory into zram and
exit; the session stays open at its prompt until after the dump. Ground truth is the typed
commands, the planted strings located in `/proc/PID/mem` after the dump, and pagemap for the three
target processes, re-read after the dump with no swapped entry changed.

| Process (sample D) | Present pages | Swapped to zram | Where the swapped pages are |
|---|---|---|---|
| bash (PID 1436) | 524 | 427 | the whole heap (354 pages), 27 of 28 stack pages, bash and libc data |
| implant (PID 1462) | 2,419 | 1,305 | heap 323 of 326, two allocator arenas, interpreter data |
| redis-server (PID 700) | 2,085 | 329 | binary data, part of a jemalloc arena, libraries |

The first two attempts at D, each with a single burst of pressure, moved no page of the three
targets into zram (in the first, `stress-ng` swapped its own pages out and back in). The target
pages moved to zram only once
more than one burst had run, which is consistent with the multi-generational LRU ageing pages that
are untouched across bursts. We report this because it shows that zram content depends on the
history of memory pressure, not only on its amount.

### 6.3 Results: correctness on lab samples

`tools/check_truth.py`, one run per sample with Volatility 3 2.28.2. Every page of the marker
passes both checks on every kernel; no failure was recorded.

| Sample | Marker pages | Resident | Swapped (pagemap) | Swap entry = pagemap | SHA-256 = fill time | Slot states (compressed / same / huge) | Encoding matched |
|---|---|---|---|---|---|---|---|
| A (6.8) | 16,384 | 4,124 | 12,260 | 12,260 / 12,260 | 16,384 / 16,384 | 6,130 / 3,065 / 3,065 | V1: 9,195 objects, 129 spanning two pages |
| B (7.0) | 16,384 | 4,099 | 12,285 | 12,285 / 12,285 | 16,384 / 16,384 | 6,143 / 3,071 / 3,071 | V2: 9,214 objects, 164 spanning |
| C (6.1) | 16,384 | 3,584 | 12,800 | 12,800 / 12,800 | 16,384 / 16,384 | 6,400 / 3,200 / 3,200 | V1: 9,600 objects, 94 spanning |
| J (5.15) | 16,384 | 4,281 | 12,103 | 12,103 / 12,103 | 16,384 / 16,384 | 6,051 / 3,026 / 3,026 | V1: 9,077 objects, 93 spanning |

The encoding column does not count independent confirmations: an object with index 0 decodes to
the same PFN and index under V1 and V2 (`((pfn << 23) | 0) << 1` equals `(pfn << 24) | 0`), so it
verifies under whichever is tried first. Every huge object has index 0 (one object per zspage),
and so does the first object of every other zspage; only objects with a nonzero index tell V1 and
V2 apart. `tools/check_truth.py` records those (`encodings_index_above_0`): 6,042 of the 9,195
objects on A, 6,078 of 9,214 on B, 6,268 of 9,600 on C and 5,929 of 9,077 on J, every one verified under the encoding
the table names.

Each page kind maps to the slot state it was designed to produce on all four kernels: text and
half-zero pages are compressed, random pages are stored huge, and the repeated-pattern pages are
same-filled. Swapped pages per device, all verified:

| Sample | zram0, lzo-rle | zram1, lz4 | zram2, zstd |
|---|---|---|---|
| A (6.8) | 4,137 / 4,137 | 4,049 / 4,049 | 4,074 / 4,074 |
| B (7.0) | 4,187 / 4,187 | 4,155 / 4,155 | 3,943 / 3,943 |
| C (6.1) | 4,096 / 4,096 | 4,608 / 4,608 | 4,096 / 4,096 |
| J (5.15) | 4,032 / 4,032 | 4,074 / 4,074 | 3,997 / 3,997 |

No swapped marker page was found in the swap cache on any sample, in agreement with pagemap: the
marker was idle, and zram's single-user pages bypass the cache (section 2.2). On these four images
the swap cache path is therefore exercised only in its negative case (section 6.4); sample F has
two slots held by a swap cache folio, not scored (section 6.10).

`linux.zram.Devices` equals the guest's `mm_stat` on every device of the five samples A to D and J
(same-filled pages, huge pages, compressed bytes and pool pages; on B, C and J also pages stored). For example, on
B the three devices hold 1,049 / 1,038 / 984 same-filled pages and 5,904,064 / 5,882,851 /
4,781,140 compressed bytes, as the guest reported.

### 6.4 Version-specific findings

The first runs on B and C failed, and the causes are worth recording because each was a place
where the code had assumed something about a kernel or about the symbol files that held on 6.8 and
did not hold elsewhere.

1. **The layer was silently not installed on C.** dwarf2json types `swap_info` as the unsized
   declaration `extern struct swap_info_struct *swap_info[]`, an array of length 0, in both the
   Debian 6.1 and the Ubuntu 7.0 ISF. The discovery code iterated over
   `min(nr_swapfiles, array length)` entries, which is none, so no zram area was found, no error
   was raised, and every plugin produced stock output. The array is now indexed by hand, bounded
   by `nr_swapfiles` (and capped at 32, above `MAX_SWAPFILES`). A silent fallback to stock
   behaviour is the designed reaction to a missing structure (section 4.5), which is why this
   failure looked like a clean run; the ground-truth check is what exposed it.
2. **Installation failed on B.** `swap_info_struct.inuse_pages` is an `atomic64_t` on 7.0, a
   structure rather than an integer. Counters are now read through their `counter` member when
   they have one.
3. **Version from the symbols, not the image.** The kernel version that orders the zsmalloc
   encodings is now taken first from the ISF's own `linux_banner`, which describes exactly the
   kernel whose types are in use, then from the image banner, then from structure layouts
   (`struct zpdesc` implies 6.14 or later; the length of `size_class.fullness_list`, 4 lists or 12
   groups, separates 6.3 and earlier from 6.4 and later). It still only orders the attempts; the object header check
   decides.
4. **The swap cache moved.** 7.0 has no `swapper_spaces` symbol: since 6.18 the swap cache is the
   per-cluster swap table (section 2.2). The reader now chooses the scheme from the ISF and, for
   the swap table, accepts a folio only if the folio's own `swap` field names the same type and
   covers the offset, so a wrong cluster size gives no hit rather than a wrong page. On B the swap
   tables are live but hold no folios: every entry is a shadow or empty. On the lab samples the
   folio path is therefore covered by unit tests only; sample F (6.19, the same swap table) has
   two slots held by a swap cache folio, whose content is not scored (section 6.10).

Once these four were fixed, B and C passed with no other change. The 7.0 table entry (`handle`
plus an anonymous union holding a 32-bit `flags`), the same-filled word stored in `handle`,
`comp_algs`, `zpdesc`, and the V2 object encoding were already handled from the version analysis
of section 2.6, and C needed nothing beyond the first fix: zsmalloc is a module on Debian, so its
static symbols are absent from the ISF, but the reader never uses them (the pool, size classes and
zspages are reached from `zram->mem_pool` and `struct page`, which need types only). The fixes
added 11 unit tests and real-kernel fixtures of 12 pages each from B (zstd device, V2) and C (lz4
device, V1).

Two observations outside this work came out of the same runs:

- **Stock `linux.lsmod.Lsmod` fails on 7.0.** On B it fails on every attempt in Volatility 3
  2.28.2 with `AttributeError: StructType has no attribute: ...taint_flag.module`, raised in
  `tainting.py` (`_module_flags_taint_post_4_10_rc1`): 7.0's `struct taint_flag` has no `module`
  member. This is an incompatibility in the framework, independent of zram and of this layer; on
  C (6.1) the same plugin works.
- **Debian's `/boot/System.map-*` is an 83-byte placeholder** that refers to the `-dbg` package.
  An ISF built with it is missing every symbol address; the real `System.map` is in
  `linux-image-<version>-dbg` under `usr/lib/debug/boot/`. Anyone building symbols for a Debian
  image meets this whether or not zram is involved.

### 6.5 Results: existing plugins on sample D

`tools/before_after.py`. "Stock" is the same Volatility 3 2.28.2 command with `--zram-disable`;
"With layer" is the command without it. The run on `develop` (2.29.0, commit `d65e75a`) gave the
same counts in every row.

| Question on sample D | Stock | With layer | Ground truth |
|---|---|---|---|
| `linux.bash.Bash --pid 1436`: attacker commands recovered | 0 of 14 (0 rows) | 14 of 14, with timestamps, plus 1 row that is not a command | 14 commands typed |
| `linux.vmayarascan.VmaYaraScan --pid 1462`: rule hits (C2 URL + key) | 70 (35 + 35) | 4,006 (2,003 + 2,003) | 4,006 in the process, 70 of them on resident pages |
| `linux.psaux.PsAux` for the three PIDs | arguments complete for 3 of 3 | identical output | 3 of 3 |
| `linux.envars.Envars` for the three PIDs | bash 15, implant 24, redis-server 0 variables | identical output | 15, 24, 0 (redis-server's environment is empty) |
| `linux.proc.Maps --pid 1462 --dump`: non-zero pages among the 6,301 dumped | 2,381 | 3,671 | 2,419 resident, 1,305 swapped |
| `linux.zram.Coverage`: swapped pages recovered (bash / implant / redis-server) | 0 | 427 / 1,305 / 329, 100% of each | 427 / 1,305 / 329 swapped |

Three notes on this table.

- The extra bash row has the command `part))` and the same timestamp as `uname -a`. It is real
  heap data, not a decoding error: `tools/bash_rows.py` shows that its two pointers lead to the
  tail of a bash-completion glob pattern (`...@(crdownload|part))`) and to the timestamp string of
  the real `uname -a` entry, and the stock plugin's heuristic accepts any pointer to a string
  followed by a pointer to `#` and ten or more digits. The same tool checks the layer for this
  process: the swap entry decoded from every PTE equals pagemap for 427 of 427 swapped pages, and
  all 21 planted strings the guest found in `/proc/1436/mem` are read back at the same virtual
  addresses. For all 14 real commands, both the history entry and the command string lie on
  swapped pages.
- `psaux` and `envars` do not change on D because the argument and environment strings of these
  three processes sit on stack pages that were still resident. The case of section 1 needs a
  process whose top-of-stack page is in zram. In the side-effects comparison over all processes
  of D (`tools/side_effects.py`, 37 stock plugins), `linux.envars.Envars` gained 7 lines and lost
  none, for `(sd-pam)` (PID 869), whose environment is on a swapped stack page. Of the other 36
  plugins, 33 printed identical output; `linux.bash.Bash` gained the 15 rows above,
  `linux.library_list.LibraryList` went from 78 to 313 lines with none lost (the dynamic linker's
  `link_map` list it reads from process memory was swapped for idle processes), and `linux.malware.malfind.Malfind`
  printed the same regions with 4 hexdump lines that were zeros in stock output now showing the
  page's real bytes. On a sample without zram all 37 plugins printed identical output with and
  without the layer.
- In the `Maps --dump` row, the stock dump has 1,305 swapped pages written as zeros. With the
  layer the number of non-zero pages rises by 1,290, which equals the implant's swapped pages that
  were stored compressed (1,305 less 15 same-filled), consistent with the same-filled pages being
  zero pages.

### 6.6 Results: cost

Wall time of the whole `vol` command, which includes loading the symbol file (most of each run),
on WSL 2 with 8 virtual cores and 7.9 GB RAM, Python 3.12.3, with the `lz4` and `zstandard`
packages installed, two interleaved runs per variant on the same cache (`tools/time_plugins.sh`).
The ratio is of the means of the two runs.

| Plugin on sample D | Stock (s) | With layer (s) | Ratio |
|---|---|---|---|
| `linux.pslist.PsList` (layer installed, no user pages read) | 16.2, 15.6 | 17.4, 17.3 | 1.09 |
| `linux.bash.Bash --pid 1436` | 16.7, 16.4 | 20.7, 19.8 | 1.22 |
| `linux.vmayarascan.VmaYaraScan --pid 1462` | 18.4, 16.5 | 19.6, 19.4 | 1.12 |

The fixed cost, between 1 and 2 s (the `PsList` row), is finding the swap areas and then resetting the types that discovery
resolved, so that plugins which attach their own classes to kernel types later (`linux.ip` does)
still get them. bash also does work that stock does not: it parses 15 history entries from pages
stock reads as missing. Before the raw-read and caching changes of section 5.4, the YARA scan took
35.4 and 32.1 s with the layer and `linux.zram.Coverage` on sample A took 55.2 and 53.8 s; after
them, 19.6 and 19.4 s, and 20.3 and 19.7 s, with identical output. Runs with Volatility's
`--parallelism processes` were not compared.

### 6.7 Tests without images

The unit suite has 806 tests, which pass in 15.6 s (`results/repo_facts.json`, fields
`tests_passed` and `tests_seconds`, written by `tools/repo_facts.py`; WSL 2, Python 3.12.3,
Volatility 3 2.28.2); `ruff check` and `ruff format --check` are clean. The unit tests run
without a memory image: swap
PTE decoding against a transcription of the kernel macros (round trips over random types and
offsets, flag bits set, `pte_none` and non-swap types rejected); `obj` decoding for V1, V2 and V3;
a synthetic kernel built in a `BufferDataLayer` with `struct page` entries, zspages, size classes,
an object spanning two non-adjacent pages, a huge zspage and a same-filled slot, read through
`ZramSwapLayer`, for nine synthetic kernel eras (5.15, 6.1, 6.8, 6.12, 6.14, 6.18 and 7.x, plus
6.8 and 6.12 built with 46-bit physical addresses); the codec vectors of section 5.3; and
real-kernel fixtures, raw slot and page bytes taken from a 6.8 image and from samples B and C. The V3
encoding is covered only by these synthetic tests, and the supported-kernel table says so; the
5.15 slot layout, first covered the same way, has since been checked on a real image (sample J,
section 6.3). The shmem and owner code of sections 4.9 and 4.10 has tests of its own: the XArray walker
on hand-built nodes (single entries at the head, value and folio entries, retry and zero entries,
sibling orders 1, 2 and 4 in a leaf, an order-9 entry in a shift-6 node, three levels, and corrupt
trees: a node pointer at shift 0, a child at the wrong shift, an unreadable node, a half-written sibling run) and the point
lookup used for the swap cache (siblings resolved, retry and zero entries empty, corrupt trees;
20 tests in all); the swap cache itself (retry and zero entries in a real XArray, a folio whose
`PG_uptodate` is clear on all three schemes, an ISF without `enum pageflags`, the 7.1 PFN entry
decode and a 7.1 table with a large folio, a shadow and the header slot); a
synthetic kernel with three shmem superblocks and an ext4 one, in the 6.1, 6.8 and 7.0 layouts,
holding tmpfs, memfd, SysV, shared anonymous and swap-list-only files, two files with inode number
2 on different mounts, and every page source (resident, zram compressed, same-filled and huge,
written back, empty slot, disk swap, non-swap type, swap cache, hole), a page index that lost a
node (unreadable, freed, reused) or its root, a large folio as 5.15 stores it, and a 2 TiB sparse
file (38 tests); and both
`swap_cgroup` layouts, `idr_base` 0 and 1, an IDR slot whose `mem_cgroup.id` disagrees (rejected),
`mem_cgroup_ids`, two tasks sharing an `mm`, a copy-on-write slot with two owners, the owner
fallbacks and every plugin's `VersionRequirement` on `ZramUtilities` (8 tests).

### 6.8 Results: shmem, tmpfs and memfd files from zram

**Probe images.** One image per kernel line (6.1, 6.8, 7.0), from the same guest setups as A, B
and C, with one 1 GB lzo-rle zram device, `vm.swappiness=200`. A probe process runs in its own systemd
unit (`u3probe.service`, so it has its own memory cgroup) and creates these objects, filling every
4 KiB page with a header naming the run, object and index (text on even pages, random bytes on odd
pages) and recording each page's SHA-256 at fill time:

| Object | Kind | Size | Held by | Large folio setting when written |
|---|---|---|---|---|
| `memfd` | `memfd_create("u3probe-memfd")` | 2 MiB | fd and a shared mapping | distribution default (off) |
| `elf` | memfd holding a copy of `/usr/bin/ls` | one binary | fd and a mapping | default |
| `shm` | `/dev/shm/u3probe-shm.bin` | 1 MiB | nothing (closed, not mapped) | default |
| `tmpfs` | file on a fresh tmpfs mount | 1 MiB | nothing | default |
| `memfd_thp` | memfd | 4 MiB | fd only | `shmem_enabled=always` |
| `huge` | file on a `huge=always` tmpfs mount | 4 MiB | nothing | `huge=always` |
| `memfd_64k` (7.0 only) | memfd | 1 MiB | fd only | 64 kB mTHP setting for shmem |

The unit's cgroup is then pushed into zram with `memory.reclaim`. Ground truth is `mincore()` on a
fresh read-only mapping of each file (a page of a fully written tmpfs file that is not in core is
in swap), read before the dump and again after it, with no entry changed on any kernel. The
truth archive of each probe holds these files with the per-page hashes.

**Check.** `tools/check_shmem.py` runs `linux.zram.ShmemFiles --dump` and `linux.zram.ShmemPages`
on the image, hashes every page of every dumped file against its fill-time SHA-256, compares each
page's source (resident or zram) with `mincore`, and checks that each dumped file's size equals
`i_size` and its hash equals the plugin's SHA-256 column. For the "before" it runs stock
`linux.pagecache.Files` and `linux.pagecache.InodePages`, both by path and given the inode address
our plugin found (`results/check_shmem_U3-probe-*.json`, summed in `results/u1u3_summary.json`).

| Probe | Objects found | Pages = fill-time SHA-256 | Swapped pages (guest truth) = SHA-256 | Source = `mincore` | XArray entries seen | Stock: memfds listed / pages by path / given the inode / of those swapped |
|---|---|---|---|---|---|---|
| 6.1 | 6 of 6 | **3,109 / 3,109** | 2,048 / 2,048 | 3,109 / 3,109 | value order 0; folio order 0 and order 9 (`huge` is 512 pages resident as one folio and 512 in zram) | 0 of 3 / 0 / 549 / 0 |
| 6.8 | 6 of 6 | **3,107 / 3,107** | 2,560 / 2,560 | 3,107 / 3,107 | value order 0; folio order 0 | 0 of 3 / 0 / 547 / 0 |
| 7.0 | 7 of 7 | **3,363 / 3,363** | 3,363 / 3,363 | 3,363 / 3,363 | value order 0 and **value order 9** (`memfd_thp` and `huge`: 2,048 pages) | 0 of 4 / 0 / 0 / 0 |
| **Total** | 19 of 19 | **9,579 / 9,579** | **7,971 / 7,971** | | | 0 of 10 / 0 / 1,096 / **0** |

Every dumped file's size equals `i_size`, and the SHA-256 column equals the dumped file's hash for
all 19 objects. The memfds are found with their holder PID; the closed `/dev/shm` and tmpfs files,
which no process holds, only through the shmem superblocks and `shmem_swaplist`.

What stock Volatility gives for the same files: `linux.pagecache.Files` lists the tmpfs and
`/dev/shm` files but none of the memfds, because they live on `shm_mnt`. `InodePages` by path gives
0 pages for every object: the fully swapped files have `nrpages` 0, and on 6.1 the half-resident
huge file aborts with "Invalid cached page" (section 4.9). Given the inode address our plugin found,
stock reads only resident pages: the 547 and 549 pages on 6.8 and 6.1 are the resident memfd pages,
and **0 swapped pages on all three kernels**.

Two kernel behaviours showed up in the probes. On 6.1 and 6.8 the 4 MiB THP objects were split at
swap-out (order-0 entries only); on 7.0 the same objects were swapped as whole 2 MiB folios, which
is the case the large-entry walker exists for. And the 64 kB mTHP setting did not apply to the
memfd: `memfd_64k` was written with only that setting on and still got order-0 folios, so on these
kernels memfd and tmpfs files follow the top-level `shmem_enabled` and the mount's `huge=` option.
Ubuntu's defaults (`shmem_enabled` never, no `huge=` on `/dev/shm`) mean large shmem swap entries
are a non-default case on Ubuntu, but one any administrator can switch on.

`ShmemFiles --dump` took 19.6 / 40.8 / 37.9 s and `ShmemPages` 18.2 / 28.3 / 33.9 s for the whole
`vol` run (6.1 / 6.8 / 7.0, warm symbol cache). The first run on a kernel, while Volatility builds that
cache, took 126.4 / 219.6 / 281.9 s for the dump (`results/shmem_dump_first_run.tsv`).

### 6.9 Results: slot owners and YARA over slots

`tools/check_owners.py` runs `linux.zram.Slots -r json` once per image and checks every swapped
truth page: on A, B, C and J, that its slot is attributed to the marker PID at the exact virtual
address in `marker.json`; on the probes, to the probe file and page index; on both, that the
slot's SHA-256 equals the fill-time hash and that its cgroup is the unit the workload ran in
(`results/check_owners_*.json`).

| Image | Swapped truth pages with the right owner | Slot SHA-256 = fill time | cgroup | Used slots by owner kind | `Slots` time |
|---|---|---|---|---|---|
| A (6.8) | **12,260 / 12,260** (PID 1396) | 12,260 | `/system.slice/zmarker.service` | process 14,848, swap header 3 | 50.5 s |
| B (7.0) | **12,285 / 12,285** (PID 1411) | 12,285 | same | process 14,863, swap header 3 | 51.6 s |
| C (6.1) | **12,800 / 12,800** (PID 633) | 12,800 | same | process 15,280, swap header 3 | 30.7 s |
| J (5.15) | **12,103 / 12,103** (PID 1297) | 12,103 | same | process 14,720, swap header 3 | 43.2 s |
| U3 probe 6.1 | **2,048 / 2,048** (file, index) | 2,048 | `/system.slice/u3probe.service` | shmem file 2,048, process 3,490, swap header 1, unattributed 1 | 26.9 s |
| U3 probe 6.8 | **2,560 / 2,560** | 2,560 | same | shmem file 2,560, process 512, swap header 1 | 40.1 s |
| U3 probe 7.0 | **3,363 / 3,363** | 3,363 | same | shmem file 3,363, process 2,036, swap header 1 | 41.4 s |
| **Total** | **57,419 / 57,419** | 57,419 | | 73,735 of 73,736 used slots accounted for (15 of them swap headers), 1 unattributed | |

Every used slot on the seven images has a process or file owner, or is a swap header (15 slots),
but one: slot 65,954 on the 6.1 probe, charged to
`u3probe.service`, is referenced by no PTE and no shmem XArray. A page between unmapping and the
freeing of its slot would look like this; we have not verified that, and the plugin reports the
slot as `unattributed` rather than guessing. No slot on these seven images has two owners (no
swapped page was shared after `fork`); sample F has 21 such slots (section 6.10).

**YARA.** `tools/check_yara.py` runs `linux.zram.YaraScan` with the toy implant rule over every
slot of sample D, and stock `linux.vmayarascan.VmaYaraScan` through the layer over every process,
and compares the hits as (PID, virtual address, rule, string) after splitting the stock hits by
whether their page is swapped (from `linux.zram.Pages`) (`results/check_yara_D-6.8.json`):

| | Hits | On swapped pages | Found by both | Found by only one |
|---|---|---|---|---|
| `linux.zram.YaraScan` (every slot) | 3,936, every one with its process owner | 3,936 | **3,936** | **0** |
| stock `VmaYaraScan` with the layer | 4,006 | 3,936 | | 70 on resident pages, which YaraScan does not scan |

No hit crossed a page boundary, so the per-slot scan lost nothing here. The three runs took 46.1 s
(YaraScan, including the owner index), 39.4 s (VmaYaraScan) and 32.7 s (`zram.Pages`).

**Regression.** `tools/check_truth.py` rerun on A, B, C and an earlier 6.8 test image with the shmem and
owner code merged equals the earlier results in every compared field
(`results/u1u3_regression.json`).

### 6.10 Results: fileless staging on stock Fedora 44 (sample F)

Sample F is the Fedora 44 Cloud Base image (kernel `6.19.10-300.fc44.x86_64`) with zram exactly as
Fedora ships it: `zram0`, sized `min(ram, 8192)` by `zram-generator`, `lzo-rle`, no recompression
algorithm, no backing device (`zram_defaults` in the results file). A stager in its own systemd
unit reproduces the PUMAKIT and BPFDoor patterns with benign payloads: a static ELF run from a
memfd, a second one run from `/dev/shm` and unlinked, and a 512 KiB configuration blob on tmpfs,
plus a 768-page heap buffer in each payload process holding a fake C2 URL and key. The pages were
pushed out in two steps: memory pressure (an idle minute and two `stress-ng` runs), then a
`memory.reclaim` write on the stager's unit for what was still resident (`stress.txt`,
`fileless/reclaim.txt` and `timings.txt` in the truth archive). At acquisition
every staged page is in zram (the device stores 34,649 pages). Scoring is by
`tools/check_fileless.py` against truth recorded in the guest; every number in this section is
from `results/fileless_F-fedora44.json`.

| Object | Pages | In zram (truth) | Stock: listed by `pagecache.Files` | Stock: pages equal to fill time | `ShmemFiles --dump`: pages equal | File SHA-256 equal |
|---|---|---|---|---|---|---|
| memfd ELF | 181 | 181 | no | 0 | 181 | yes |
| deleted `/dev/shm` ELF | 181 | 181 | yes | 0 | 181 | yes |
| tmpfs blob | 128 | 128 | yes | 0 | 128 | yes |
| **Total** | **490** | **490** | | **0** | **490** | |

The stock column is the best stock Volatility 3 offers for each object: `linux.proc.Maps --dump`
of the running payload for the two ELFs, `linux.pagecache.InodePages` for the blob.

- **Heap buffers of the payloads** (768 swapped pages each). Stock `VmaYaraScan` finds no hit in
  either process; through the layer it finds `$c2` 768 times and `$key` 769 times in each.
- **Owners.** `linux.zram.Slots` attributes every staged slot exactly: 181, 181 and 128 slots to
  their file and page index, 768 and 768 to their process and virtual address, each slot's SHA-256
  equal to fill time. Over the whole device, each of the 34,649 used slots gets an owner kind
  (30,987 process, 3,659 shmem file, 2 swap cache only, 1 swap header). Of them 21 have two
  owners, the same address in two `sshd-session` processes (as `fork` leaves a shared swapped
  page), and both are listed (`vol/o_slots.json` in the truth archive). No guest truth was recorded for those 21 slots or
  for the two swap cache slots, so they are reported here and not scored.
- **Cgroups.** Every staged slot carries the cgroup `/system.slice/zfl-stager.service`, read
  through Fedora's `mem_cgroup_ids` layout; 5,181 slots carry that cgroup in all, which is
  21,221,376 bytes against the 21,422,080 the guest's `memory.swap.current` reported for the unit.
- **YARA inside the staged files.** `linux.zram.YaraScan` finds the rule's strings in the files
  themselves, each hit owned by the file: 128 pages of the blob (`$magic` 128, `$c2` 16, `$key` 16)
  and 1 page of each ELF, on swapped pages only a slot scan reaches.

The payloads are benign stand-ins that reproduce the staging pattern, not real malware, and the
image is a consistent QEMU dump (section 7.1).

### 6.11 Results: a real red-team agent recovered from zram (sample M)

Sample M is the same stock Fedora 44 image as F (kernel `6.19.10-300.fc44.x86_64`, zram as Fedora
ships it), with one change: the fileless payload is a real, unmodified, publicly released
post-exploitation tool, not a benign stand-in. It is the Merlin agent (`Ne0nd0g/merlin-agent`,
`merlinAgent-Linux-x64`, GPLv3, 12,673,148 bytes, SHA-256 `cee7b2ea…`). The agent is run fileless:
`memfd_create`, the agent's bytes written to the fd, then `execveat(fd, AT_EMPTY_PATH)` in a child,
which runs as `/memfd:mrl-tgt (deleted)`; the child's `/proc/<pid>/exe`, re-read, hashes equal to
the staged bytes, so the running process is the agent and no file is on disk. A forced
`memory.reclaim` on its unit pushes the memfd's pages to zram. The agent beacons to a dead local
address with a long sleep and the guest has no route out; it was run only inside the throwaway offline
VM. The agent is the unmodified Merlin agent, which is GPLv3 and publicly available upstream; because
recovering it is the point, sample M's memory image necessarily contains its pages, so publishing the
image redistributes the unmodified GPLv3 work, done with attribution and a pointer to the upstream
source (release v2.6.0, github.com/Ne0nd0g/merlin-agent/tree/v2.6.0). It is not part of the entry's own code and is not shipped as
a standalone binary. Every number here is from `results/merlin_M-fedora44.json` (truth: `state.json`,
`validate.json` in the sample's archive).

Stock Volatility 3 cannot recover it: `linux.pagecache.Files` does not list the memfd (it is on
`shm_mnt`), and `linux.proc.Maps --pid 1413 --dump` writes the mapping but does not reproduce the
binary, because its pages are compressed in zram. `linux.zram.ShmemFiles --dump` lists the memfd
(inode 58, path `/memfd:mrl-tgt`, unlinked, size 12,673,148, 3,095 pages, holder PID 1413) and
writes the file. Of the 3,095 pages, 3,095 were swapped and 3,073 were recovered directly from
compressed zram; `linux.zram.ShmemPages` shows source `zram` on those 3,073. The remaining 22 pages
are exactly the 22 all-zero pages of the agent binary; their zram slots were left unbacked when the
forced reclaim returned `-EAGAIN`. The plugin flags those 22 as unreadable rather than inventing
content, so it withholds the per-file SHA-256 (section 4.9): the `SHA-256` column reads the
unreadable marker, not a hash. Because the unreadable pages' true content is zero and `--dump`
writes unreadable pages as zeros, the written file is nonetheless byte-exact, and its SHA-256
equals the real Merlin binary (`cee7b2ea…`). A re-run reproduced the 3,073/3,095 split and the same
22 zero pages exactly, so the result is deterministic. Sample M thus answers the natural objection
to sample F, that its payloads are look-alikes: here a documented, publicly released implant is
recovered byte-exact from compressed swap, where stock Volatility 3 can neither list nor
reconstruct it. The one honest caveat is that the per-file hash column is withheld whenever any
page is unreadable, by design; the recovered bytes are still verifiable against the original.

## 7 Limitations and false-positive analysis

The layer adds bytes to the analyst's view, so the relevant risk is a false positive: content
returned for an address that the process did not hold at that address at acquisition time. This
section lists where that can happen and where the layer simply cannot help.

### 7.1 Smear in live acquisitions

On an image taken by a live acquisition tool (LiME, AVML), different physical pages are copied at
different times [PFB19]. A swapped page is reached through four separately copied places: the PTE,
the zram slot table, the zsmalloc handle and the zspage pages. If the process faulted the page back
in during acquisition, zram freed the slot (section 2.2); if the slot was then reused for another
page, possibly from another process, a stale PTE in the image points at a slot that now holds
someone else's data. Every structural check passes in that case: the slot is valid, the handle
header matches, the stream decompresses. This is the one way the layer can attribute real data to
the wrong process, and it cannot be detected from the image alone.

What limits it: the window is the acquisition time, and the error requires both a swap-in and a
reuse of the same swap offset inside that window. We have not measured how often this happens on
live acquisitions, and do not claim a rate. What the analyst should do: prefer atomic
acquisition (hypervisor snapshots, `dump-guest-memory`, crash dumps) when zram is in use; treat a
decoded page from a live image as evidence of content held in zram by *some* process at
acquisition time, and corroborate attribution (for example, a bash history entry's timestamp and
the session it belongs to). The ground-truth samples in this paper are all atomic.

### 7.2 Pages the layer cannot produce

- **Written-back pages.** With `CONFIG_ZRAM_WRITEBACK` and a backing device configured, idle or
  incompressible pages may be moved to disk. The slot then holds a block index on that device.
  These pages are reported as written back and are not readable; reading them would need an image
  of the backing device.
- **Disk swap.** Pages on a swap partition or file are reported through the framework's
  `SwappedInvalidAddressException` with their offset, which an analyst with an image of the swap
  device can use. Reading disk swap is not part of this work.
- **Unsupported algorithms and parameters.** 842 is not decoded. A zstd frame is recognised as
  a dictionary frame only if its header carries a dictionary ID, and is then reported as
  unsupported; a raw-content dictionary (loaded by the kernel with
  `zstd_create_cdict_byreference`) gives frames with dictionary ID 0, which fail as a
  decompression error, so they too are reported, not guessed. LZ4 blocks compressed with a dictionary carry no marker;
  a block that references the dictionary fails decoding (the back-reference reaches before the
  start of the output) and is reported as a decompression error, while a block that does not
  reference it decodes correctly. Pages using a recompression algorithm whose name cannot be read are
  reported, not guessed.
- **Failures after `is_valid()`.** `is_valid()` answers from the slot table without
  decompressing (section 4.4), so a slot whose zsmalloc lookup or decompression fails passes
  `is_valid()` and then raises `InvalidAddressException` on read. A plugin that tests `is_valid()`
  and reads without catching can meet an exception it did not expect; this never happened on the
  samples.
- **A lost part of a shmem file's page index.** If an XArray node of a file's page cache cannot
  be read (smear, or a physical range missing from the image), or was freed or reused while the
  image was taken, the pages below it are unknown (section 4.9). `linux.zram.ShmemFiles` counts
  them as unreadable, withholds the SHA-256 and warns; `linux.zram.ShmemPages` gives one row for the
  range; a slot owned only through it comes out unattributed. This is unit-tested only: the 19
  staged files of the probes and the three of sample F were all read whole (every page equal to the
  guest's record), so the samples do not show this case. Four things still go unseen: a slot
  overwritten inside an intact node, or still empty because the kernel had written only 1, 2, 4, ...
  slots of a large entry; a resident page whose frame was reused after the index was copied (the
  reader does not compare the page's `mapping` with the file; on 5.15 the head's `index` gives some
  of these away); a file that its superblock's `s_inodes` list no longer reaches,
  which is listed only if it is on `shmem_swaplist`; and a mismatch with the file's own page counts
  (`nrpages`, `swapped`), which the reader does not compare with what it found.
- **Sparse and reserved shmem pages.** A file with more than 64 GiB of holes is listed with its page
  counts, but neither hashed nor written (.NET 7 and later keep a 2 TiB memfd per process, nearly
  all of it holes [DOTNET-DM]). A page reserved with `fallocate` and never written reads as zeros on
  the live system; the reader does not check its `PG_uptodate` flag and shows what the frame holds.
- **Swap cache.** For pages that are both in the swap cache and in zram, the cached page is
  authoritative (section 2.2). The layer checks the swap cache before zram. Where the ISF has the
  `swapper_spaces` symbol (up to 6.17) it walks the XArray of the address space for the entry; where
  `swap_cluster_info` has a `table` member (6.18 and later) it reads the swap table and accepts a
  folio only if the folio's own `swap` field names the same type and covers the offset; the 7.1
  table's PFN entries are decoded the same way (section 4.4). A folio whose `PG_uptodate` flag is
  clear (a swap-in whose read has not completed) is not used; the page is read from zram, which
  still holds it. An unknown table format fails the `swap` check and the page is read from zram,
  which is current unless the cached copy has since been modified (possible only for a page
  shared by several processes). On samples A, C and J the XArray was
  consulted for every swapped marker page and on B the swap table, with no hit in either case
  (section 6.4). The only hits our checks have seen on a real image are the two swap cache slots
  of sample F (section 6.10), which are not scored; a page read from the swap cache and compared with guest truth is
  covered by unit tests only. For zram, single-user pages bypass the swap
  cache entirely, so this case is limited to pages shared between processes or brought into the
  cache by swap readahead.

### 7.3 Configurations outside scope

- **Architectures.** Only x86_64. The swap entry encoding is architecture-specific, and Volatility
  3 2.28.2 has no AArch64 Linux layer; an AArch64 port is an open pull request [VOL3-1088]. This
  excludes Android phones, the largest zram population, until that support exists. The zram and
  zsmalloc readers are architecture-neutral apart from `MAX_POSSIBLE_PHYSMEM_BITS` and the vmemmap
  base.
- **5-level paging.** Volatility 3 2.28.2 translates only 4-level page tables. On any LA57 CPU, a
  kernel built with 5-level support (the distribution default for years, and every kernel from
  6.16, when commit 7212b58d6d71 removed `CONFIG_X86_5LEVEL` [K-5LEVEL]) uses 5-level paging
  unless booted with `no5lvl`. Such images cannot be analysed by
  Volatility 3 at all, with or without this work. The sample guests run on a host without LA57.
- **Kernels built without `CONFIG_X86_5LEVEL`.** Before 6.16 the option could be off, which
  changes `MAX_POSSIBLE_PHYSMEM_BITS` from 52 to 46 and therefore the zsmalloc `obj` layout
  (section 2.4). The reader tries each of the three encodings with both 40 and 34 PFN bits, and
  the object header check selects the one that matches. The 34-bit variants are covered by
  synthetic unit tests only (eras 6.8 and 6.12 built with 46-bit physical addresses); on all four
  lab samples every object matched a 40-bit variant (section 6.3).
- **32-bit and PAE kernels.** Different swap entry encoding; not supported.
- **zswap.** zswap compresses pages in front of a disk swap device and keeps its own index of them,
  separate from any block device. It is a different structure from zram, and Richard and Case's
  2014 zswap work does not carry over to current kernels unchanged. Not supported; a natural
  extension, since the PTE side of this design is identical.
- **Newest kernels.** From 7.0 the slot entry is a `handle` plus a union holding a 32-bit `flags`;
  from 7.3 zsmalloc uses the V3 `obj` encoding. The 7.0 slot entry, `zpdesc` and the swap table
  have been run against a real image (sample B, section 6.3). The V3 encoding and the 7.1 swap table
  with PFN entries are covered only by synthetic tests (the 5.15 slot layout ran on sample J).
- **Recompression and writeback.** Covered only by synthetic tests: `CONFIG_ZRAM_MULTI_COMP` is
  off in all four lab sample kernels and no sample has a backing device, so no slot carries a
  recompression priority or is written back. Both are in the default kernel configuration of
  Fedora and Arch and enabled by default on ChromeOS (section 2.7), so an image from those systems
  exercises paths no real image has tested here.

### 7.4 Memory not reached through PTEs

Shared memory and tmpfs pages (files under `/dev/shm`, `/tmp` where it is tmpfs, memfds, SysV
shared memory) are swapped through the page cache, not through PTEs (section 2.1). The translation
layer therefore does not resolve them for process plugins: a process that maps a swapped memfd
still sees those pages as invalid through `linux.proc.Maps` or `vmayarascan`. They are read from
the file side instead, by `linux.zram.ShmemFiles` and `ShmemPages` (section 4.9), and attributed
to their file by `linux.zram.Slots`. Stock page cache plugins (`linux.pagecache.*`) are not
changed: they still drop the swap entries. Files that are never swapped stay out of scope: memfds
created with `MFD_HUGETLB` live on hugetlbfs, which does not swap. A zram device used as a
filesystem (for example a compressed `/tmp`) is not swap and is reached only through `Slots`,
without owners.

### 7.5 False positives by construction

Outside smear, a wrong page would require a wrong interpretation of a structure. The layer guards
each step: swap types must be below `nr_swapfiles` and must have been matched to a zram device by
a back-pointer; slots must be inside the device; the zspage magic, size class, object index and
the 64-bit handle tag must all agree; the decompressor must consume the whole stream and produce
exactly 4096 bytes. A version mismatch in the hard-coded zsmalloc macros produces verification
failures, which are reported, not wrong pages; the swap PTE encoding (section 2.6) has no such
check. A swap cache folio is used only when its `PG_uptodate` flag is set: the kernel adds a
folio to the swap cache before the swap-in read fills it, and a dump taken in that window holds a
folio whose bytes are not the page yet; the layer reads the zram slot instead (section 4.4). An
ISF without `enum pageflags` cannot be checked this way, and the folio is then used as before,
with a debug log line. An attacker with kernel write access can forge any of these
structures, as with any memory forensics artefact; an attacker with only user-space control
influences the page contents but not the slot table, handles or headers.

### 7.6 Paths not exercised on a real image

Each item below has unit tests on a synthetic kernel, but no sample contains it:

- a shmem page found in the swap cache (no probe page was in it);
- SysV shared memory and shared anonymous memory with swapped pages;
- shmem pages on a disk swap device, and written-back zram slots under a shmem file;
- a lost part of a shmem file's page index (section 7.2), and the page-by-page large folios of 5.15
  (no shmem probe was run on that kernel).

Fedora's `mem_cgroup_ids` (6.19), listed here before, has since met a real image: on the stock
Fedora 44 sample F every slot of the staged files and of the payloads' buffers carries the cgroup
`/system.slice/zfl-stager.service` (`results/fileless_F-fedora44.json`, `slots`). The same sample
covers a YARA hit inside a shmem file, with the file as owner (section 6.10, `yara_shmem_files`).
A slot with two owners (a swapped page shared after `fork`), also listed here before, occurs 21
times on sample F, and two of its slots are held only by a swap cache folio; `linux.zram.Slots`
reports both cases, but no guest truth was recorded for them, so those paths are exercised on a
real image and not verified.

The cgroup column of `Slots` and `YaraScan` covers 5.15 to 7.1 only: from 7.2 the kernel has no
`swap_cgroup_ctrl` (section 4.10, commit 4e8e1c498de9) and the column is `NotAvailable`.

Also not covered: the one unattributed slot on the 6.1 probe is unexplained (section 6.9); a
string split across two swapped pages is found by `VmaYaraScan` but not by `linux.zram.YaraScan`,
which scans one slot at a time; holder PIDs come from fd tables and mappings only, so a file kept
alive by something else (a SysV segment no process has attached, a kernel reference) shows no
holder; and the shmem plugins were run with release 2.28.2, not with `develop`.

## 8 Use in investigations

The excerpts below are from sample D unless noted (`results/side_effects.json` and
`results/D-6.8.linux.zram.Coverage.txt`).

1. **Install.** `pip install volatility3 lz4 zstandard` and clone the entry; nothing else is
   installed into Volatility.
2. **Get symbols that include zram.** For distribution kernels, run dwarf2json with the kernel's
   `vmlinux`, `System.map` and the zram module's debug file (`--elf-types`). Without zram types,
   Volatility runs as before and logs the command to build them.
3. **Check whether zram matters for this image.** `vol -p zram-vol3/plugins -s symbols -f
   image.elf linux.swap.Areas` lists the swap areas; `linux.zram.Devices` shows how many pages each
   zram device holds and with which algorithm. If zram holds nothing, stop here. On sample B
   (columns abridged):

   ```
   Swap type  Device  Disk size   Algorithm  Slots   Pages stored  Same-filled  Huge  Written back  Compressed bytes  Pool pages
   0          zram0   1073741824  lzo-rle    262144  5120          1049         1048  0             5904064           1781
   1          zram1   1073741824  lz4        262144  5112          1038         1039  0             5882851           1766
   2          zram2   1073741824  zstd       262144  4634          984          984   0             4781140           1554
   ```
4. **Run the usual plugins.** With the plugin directory on `-p`, `linux.bash.Bash`,
   `linux.psaux.PsAux`, `linux.envars.Envars`, `linux.vmayarascan.VmaYaraScan` and
   `linux.proc.Maps --dump` read zram pages with no further options. One INFO line in the log
   confirms the layer is active. On sample D, `linux.bash.Bash --pid 1436` prints no history rows
   with `--zram-disable` and, with the layer, the rows shown in "Results at a glance" (the
   `part))` row is discussed under the before/after table of the evaluation).
5. **Measure what was hidden.** `linux.zram.Coverage` shows, per process, how many pages were
   recovered from zram, and how many remain unreadable and why (written back, disk swap, other).
   A process with a large share of its memory in zram was idle at acquisition, which is itself
   worth noting. On sample D (columns abridged; the omitted columns, zram unreadable, disk swap,
   special swap entries and other non-present, are 0 for all three):

   ```
   PID   Comm          Resident  Swapped  Recovered  Compressed  Same-filled  Huge  In swap cache  Recovered % of swapped
   700   redis-server  2087      329      329        321         5            3     0              100.0
   1436  bash          526       427      427        409         18           0     0              100.0
   1462  python3       2421      1305     1305       1290        15           0     0              100.0
   ```

   The plugin's Resident column is 2 pages higher for each process than the guest's pagemap count
   in section 6.2: Volatility's page walk counts the present PTEs of the `[vvar]` mapping, which is
   `VM_PFNMAP`, and the kernel's page walk behind pagemap skips such mappings. The Swapped and
   Recovered columns equal the guest's counts.
6. **Look for staged files.** `linux.zram.ShmemFiles` lists every tmpfs, `/dev/shm` and memfd file
   with its holder PIDs and how many of its pages came from zram; `--swapped` keeps only files with
   swapped pages, and `--path ... --dump` writes one file for hashing or reverse engineering. A
   memfd named like PUMAKIT's (`/memfd:tgt`), or an executable in `/dev/shm`, is the lead to follow.
   `linux.zram.YaraScan` runs a rule over every zram slot at once and names the process or file
   behind each hit, including slots no current process maps.
7. **Compare.** Re-running a plugin with `--zram-disable` gives the stock result; the difference is
   exactly what came from zram. `tools/before_after.py` automates this for any plugin.
8. **Document the evidence chain.** For any finding that rests on a decoded page,
   `linux.zram.Pages --pid N` gives the swap entry, slot, handle, object location, algorithm and
   SHA-256, and `--dump` writes the page. These allow an independent reviewer to re-derive the page
   in `volshell`.
9. **Weigh acquisition method.** If the image came from a live tool, apply section 7.1 before
   attributing decoded content to a specific process.

## 9 Why this entry should win

- **Analysis curve.** Before it, a Linux page swapped to zram was lost to Volatility 3 and every
  plugin hid the loss. With it, the attacker's shell history goes from 0 of 14 commands to all 14, a
  YARA rule from 70 to 4,006 hits, and a fileless payload staged in a memfd from unlisted and
  unreadable to rebuilt hash-equal, with zram configured as Ubuntu's package and Fedora's own
  image configure it.
- **Core capability, not one more plugin.** The layer extends what every existing and future
  Linux plugin can read, with no framework patch and no change to any plugin. It uses the same
  `swap_layers` requirement names as the Windows pagefile support, so it can move upstream in that
  shape if the maintainers want it ("Why no framework patch" in section 4).
- **Evidence that exists nowhere else.** A payload staged in RAM and then compressed is on no disk
  and in no page table; the shmem reader and the slot owner index find it and say whose it is.
- **It builds on this community's own research.** Richard and Case set the goal in 2014 for zswap;
  this carries it to zram, the design distributions ship today, and to Volatility 3.
- **Checked, not asserted.** 49,448 of 49,448 swapped pages, 9,579 of 9,579 shmem pages and 57,419
  of 57,419 owners against ground truth recorded inside the guest; 37 of 37 stock plugins
  unchanged on an image without zram; 806 tests; every number traced to a results file or a
  sample's truth archive (Appendix B). What it cannot do is listed as plainly, in section 7.

The same structure extends to zswap and, once Volatility 3 supports AArch64, to Android, where
zram is the swap mechanism.

## References

Kernel commits are cited by their first 12 hex digits; each resolves at
`https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=<sha>`. "First in"
is the earliest mainline tag containing the commit. Kernel files are cited at a tag on
`https://elixir.bootlin.com/linux/<tag>/source/<path>`. All were read on 2026-12-11.

Linux kernel sources:

- [K-PGTABLE64] `arch/x86/include/asm/pgtable_64.h` at v6.8 (swap entry macros).
  https://elixir.bootlin.com/linux/v6.8/source/arch/x86/include/asm/pgtable_64.h
- [K-PGTYPES] `arch/x86/include/asm/pgtable_types.h` and `pgtable_64_types.h` at v6.8
  (`_PAGE_SWP_SOFT_DIRTY`, `_PAGE_SWP_UFFD_WP`, `_PAGE_SWP_EXCLUSIVE`).
  https://elixir.bootlin.com/linux/v6.8/source/arch/x86/include/asm/pgtable_types.h
- [K-PGTABLE64TYPES] `arch/x86/include/asm/pgtable_64_types.h` at v6.8 (`MAX_POSSIBLE_PHYSMEM_BITS`
  under `CONFIG_X86_5LEVEL`) and `arch/x86/include/asm/sparsemem.h` (`MAX_PHYSMEM_BITS`).
  https://elixir.bootlin.com/linux/v6.8/source/arch/x86/include/asm/pgtable_64_types.h
- [K-L1TF] Linus Torvalds. x86/speculation/l1tf: Protect swap entries against L1TF. Commit
  2f22b4cd45b6, 2018 (first in v4.19); with Andi Kleen, x86/speculation/l1tf: Invert all not
  present mappings, commit f22cc87f6c1f.
- [K-SWAPH] `include/linux/swap.h` at v6.8 (`MAX_SWAPFILES_SHIFT`, special swap types).
  https://elixir.bootlin.com/linux/v6.8/source/include/linux/swap.h
- [K-SWAPOPS] `include/linux/swapops.h` at v6.8 (`swp_to_radix_entry`, generic `SWP_TYPE_SHIFT`).
  https://elixir.bootlin.com/linux/v6.8/source/include/linux/swapops.h
- [K-SWAPH-MM] `mm/swap.h` and `mm/swap_state.c` at v6.8 (`SWAP_ADDRESS_SPACE_SHIFT`,
  `swapper_spaces`). https://elixir.bootlin.com/linux/v6.8/source/mm/swap.h
- [K-SWAPTABLE] Kairui Song. mm, swap: use the swap table for the swap cache and switch API.
  Commit 8578e0c00dcf, 2025 (first in v6.18).
- [K-SWAPTABLE71] Kairui Song. mm, swap: implement helpers for reserving data in the swap table.
  Commit 62629ae49baa (first in v7.1); layout in `mm/swap_table.h`.
- [K-ZRAMDOC] Documentation/admin-guide/blockdev/zram.rst.
  https://docs.kernel.org/admin-guide/blockdev/zram.html
- [K-ZRAMDRVH] `drivers/block/zram/zram_drv.h` at v5.15, v6.1, v6.8, v6.12, v6.14, v6.18 and
  master; and Sergey Senozhatsky, zram: do not waste zram_table_entry flags bits, commit
  f635725c3905 (first in v6.1); zram: remove entry element member, b4444a849f18 (v6.14); zram:
  sleepable entry locking, bd175a1d84e3 (v6.15); zram: use u32 for entry ac_time tracking,
  2e8ff2f51dde (v7.0); Mike Galbraith, zram: Replace bit spinlocks with a spinlock_t, 9518e5bfaae1
  (v6.12); Sebastian Andrzej Siewior, zram: Remove ZRAM_LOCK, 6086aeb49e3d (v6.12).
  https://elixir.bootlin.com/linux/v6.8/source/drivers/block/zram/zram_drv.h
- [K-ZRAMWB] Minchan Kim. zram: write incompressible pages to backing device. Commit
  db8ffbd4e763, 2017 (first in v4.14).
- [K-MULTICOMP] Sergey Senozhatsky. zram: preparation for multi-zcomp support, commit
  7ac07a26dea7; zram: introduce recompress sysfs knob, commit 84b33bf78889 (both first in v6.2).
- [K-ZRAMBACKENDS] Sergey Senozhatsky. zram: introduce custom comp backends API, commit
  917a59e81c34; zram: introduce algorithm_params device attribute, 4eac932103a5; zram: add
  dictionary support to zstd backend, 6a559ecd6e7e (all first in v6.12); zram: add zlib compression
  backend support, 84112e314f69 (v6.12).
- [K-ZSMALLOC] `mm/zsmalloc.c` at v5.15, v6.8, v6.14 and master.
  https://elixir.bootlin.com/linux/v6.8/source/mm/zsmalloc.c ; and Matthew Wilcox, zsmalloc: Stop
  using slab fields in struct page, commit ffedd09fa9b0 (first in v5.17).
- [K-ZS-V2] Chengming Zhou. mm/zsmalloc: don't need to reserve LSB in handle. Commit 26e93839d6d9,
  2024 (first in v6.9).
- [K-ZS-V3] Wenchao Hao. mm/zsmalloc: encode class index in obj value for lockless class lookup.
  Commit 9909b088b1f0, 2026 (first in v7.3).
- [K-ZPDESC] Alex Shi, Hyeonggon Yoo et al. mm/zsmalloc: add zpdesc memory descriptor for
  zswap.zpool, commit f4e33d325fe6, and the rest of that series (first in v6.14); `mm/zpdesc.h`.
  https://elixir.bootlin.com/linux/v6.14/source/mm/zpdesc.h
- [K-5LEVEL] Kirill A. Shutemov. x86/mm/64: Make 5-level paging support unconditional. Commit
  7212b58d6d71, 2025 (first in v6.16).
- [K-LZORLE] Dave Rodgman. lib/lzo: implement run-length encoding, commit 5ee4014af99f; lib/lzo:
  separate lzo-rle from lzo, commit 45ec975efb52 (both first in v5.1).
- [K-LZORST] Documentation/staging/lzo.rst at v6.8 ("LZO stream format as understood by Linux's
  LZO decompressor").
  https://elixir.bootlin.com/linux/v6.8/source/Documentation/staging/lzo.rst
- [K-LZORLE-DEF] Dave Rodgman. zram: default to lzo-rle instead of lzo. Linux commit ce82f19fd580,
  2019-03-13 (Linux 5.1).
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=ce82f19fd580
- [K-SKIPCACHE] Minchan Kim. mm, swap: skip swapcache for swapin of synchronous device. Linux
  commit 0bcac06f27d7, November 2017 (Linux 4.15).
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=0bcac06f27d7528591c27ac2b093ccd71c5d0168
- [K-MEMORY] Linux v6.8, `mm/memory.c`, `do_swap_page()`.
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/mm/memory.c?h=v6.8
- [K-SWAPFILE] Linux v6.8, `mm/swapfile.c` (`SWP_SYNCHRONOUS_IO`, `swap_slot_free_notify`).
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/mm/swapfile.c?h=v6.8
- [K-ZRAMDRV] Linux v6.8, `drivers/block/zram/zram_drv.c` (`zram_slot_free_notify`,
  `QUEUE_FLAG_SYNCHRONOUS`).
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/block/zram/zram_drv.c?h=v6.8
- [K-VMSCAN] `mm/vmscan.c` at v6.8 (`shrink_folio_list`, `TTU_SPLIT_HUGE_PMD`).
  https://elixir.bootlin.com/linux/v6.8/source/mm/vmscan.c
- [K-SHMEM] Linux v6.8, `mm/shmem.c`.
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/mm/shmem.c?h=v6.8
- [K-SHMEM70] `mm/shmem.c` at v6.1 and v7.0 (`shmem_writepage` splitting large folios;
  `shmem_writeout` swapping them whole under `CONFIG_THP_SWAP`, `shmem_split_large_entry`,
  `shmem_swaplist`); `mm/memfd.c` (`memfd_create`, `shmem_file_setup`).
  https://elixir.bootlin.com/linux/v7.0/source/mm/shmem.c
- [K-XARRAY] `include/linux/xarray.h` at v6.8 (value entries, sibling and node internal entries)
  and `include/linux/swapops.h` (`SWP_TYPE_SHIFT`).
  https://elixir.bootlin.com/linux/v6.8/source/include/linux/xarray.h
- [K-MULTIINDEX] Matthew Wilcox. mm: Use multi-index entries in the page cache. Commit
  6b24ca4a1a8d (first in v5.17); before it, `shmem_add_to_page_cache` at v5.15 and v5.16.
- [K-SWAPCGROUP] `mm/swap_cgroup.c` at v6.8 and v7.0 (`swap_cgroup_ctrl`, the page-array and flat
  layouts). https://elixir.bootlin.com/linux/v7.0/source/mm/swap_cgroup.c
- [K-SWAPCGROUP-RM] Kairui Song. mm/memcg: remove no longer used swap cgroup array. Commit
  4e8e1c498de9 (first in v7.2).
- [K-MEMCG] `mm/memcontrol.c` and `include/linux/memcontrol.h` at v6.8 and v7.0 (`mem_cgroup_idr`,
  `mem_cgroup_private_ids`); `struct kernfs_node` member names from the 7.0 ISF. https://elixir.bootlin.com/linux/v7.0/source/mm/memcontrol.c
- [K-PAGEMAP] Linux v6.8, `Documentation/admin-guide/mm/pagemap.rst` (bits 0 to 4 swap type,
  5 to 54 swap offset, 62 swapped, 63 present).
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/admin-guide/mm/pagemap.rst?h=v6.8
- [K-SYSCTL-VM] Documentation/admin-guide/sysctl/vm.rst (`swappiness`).
  https://docs.kernel.org/admin-guide/sysctl/vm.html
- [CGROUP2] Linux v6.8, `Documentation/admin-guide/cgroup-v2.rst`, `memory.reclaim`.
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/Documentation/admin-guide/cgroup-v2.rst?h=v6.8

Other sources:

- [RC14] Golden G. Richard III and Andrew Case. In lieu of swap: Analyzing compressed RAM in Mac
  OS X and Linux. Digital Investigation 11 (2014), S3 to S12 (Proceedings of DFRWS USA 2014).
  doi:10.1016/j.diin.2014.05.011. https://cct.lsu.edu/~golden/Papers/DFRWS2014-1.pdf
- [MITRE-T1027-011] MITRE ATT&CK. Obfuscated Files or Information: Fileless Storage, T1027.011
  (Enterprise; page last modified 3 November 2026). https://attack.mitre.org/techniques/T1027/011/
- [ELASTIC-BPFDOOR] Jake King and Colson Wilhoit. A peek behind the BPFDoor. Elastic Security
  Labs, 13 July 2022. https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor
- [ELASTIC-PUMAKIT] Remco Sprooten and Ruben Groenewoud. Declawing PUMAKIT. Elastic Security Labs,
  12 December 2024. https://www.elastic.co/security-labs/declawing-pumakit
- [VF14] Andrew Case. New paper: In lieu of swap: Analyzing compressed RAM in Mac OS X and Linux.
  Volatility Foundation, 2014-08-14 (states the best paper award).
  https://volatilityfoundation.org/new-paper-in-lieu-of-swap-analyzing-compressed-ram-in-mac-os-x-and-linux/
- [VOL2] Volatility Foundation. Volatility 2 (archived), `volatility/plugins/mac/compressed_swap.py`
  and `volatility/plugins/linux/`.
  https://github.com/volatilityfoundation/volatility/blob/master/volatility/plugins/mac/compressed_swap.py
- [CRASH] crash-utility. `diskdump.c`, `try_zram_decompress()`; commits b12bdd36cf7c
  (2020-04-13, zram support, contributed by Zhao Qianli), 3b0ab4634de8 (2020-05-28, x86_64),
  the Hatayama Daisuke series of 2020-12-25 (8ffcccf739 and following), 0172e35083 (2023-09-11,
  zsmalloc changes in 5.17 and 6.1), 582febffa8 (2023-10-20, swap cache lookup), 38acd02c7f
  (2023-11-17, `comp_algs` in 6.2), a584e9752fb2 (2024-02-20, LZO-RLE decompressor).
  https://github.com/crash-utility/crash/blob/master/diskdump.c
- [OLAK] Penguin38. OpenLinuxAnalysisKit (linux-parser), an extension for crash; README and
  commit log read 2026-12-24 (first commits under `zram/` and `shmem/`: 2024-03-26 and
  2024-03-27). GPL-3.0.
  https://github.com/Penguin38/OpenLinuxAnalysisKit
- [TMPFSR] Vu Bao Tri Lam. TmpfsRecover, a Volatility 3 plugin for named tmpfs files (an entry to
  the 2026 Volatility Plugin Contest); README, `docs/USAGE.md` and `docs/CONTEST.md` read
  2026-12-24 (repository created 2026-12-16).
  https://github.com/Tlaamz/TmpfsRecover
- [DOTNET-DM] .NET runtime, `src/coreclr/minipal/Unix/doublemapping.cpp` at v7.0.0 and v9.0.0
  (`MaxDoubleMappedSize`, `memfd_create("doublemapper")`).
  https://github.com/dotnet/runtime/blob/v9.0.0/src/coreclr/minipal/Unix/doublemapping.cpp
- [FLARE19] Blaine Stancill, Sebastian Vogl and Omar Sardar. Finding Evil in Windows 10 Compressed
  Memory, Part One: Volatility and Rekall Tools. FireEye (now Google Cloud) blog, 2019-07-25.
  https://cloud.google.com/blog/topics/threat-intelligence/finding-evil-in-windows-ten-compressed-memory-part-one
- [FEDORA-ZRAM] Fedora Project. Changes/SwapOnZRAM (targeted release Fedora 33).
  https://fedoraproject.org/wiki/Changes/SwapOnZRAM
- [FEDORA-ZRAM34] Fedora Project. Changes/Scale ZRAM to full memory size (Fedora 34).
  https://fedoraproject.org/wiki/Changes/Scale_ZRAM_to_full_memory_size
- [FEDORA-KCONFIG] Fedora Project. Kernel package, `kernel-x86_64-fedora.config` (rawhide;
  `CONFIG_ZRAM_DEF_COMP_LZORLE`, `CONFIG_ZRAM_MULTI_COMP`, `CONFIG_ZRAM_WRITEBACK`).
  https://src.fedoraproject.org/rpms/kernel/blob/rawhide/f/kernel-x86_64-fedora.config
- [ARCH-KCONFIG] Arch Linux. `linux` package, `config.x86_64` (`CONFIG_ZRAM_DEF_COMP`,
  `CONFIG_ZRAM_MULTI_COMP`, `CONFIG_ZRAM_WRITEBACK`).
  https://gitlab.archlinux.org/archlinux/packaging/packages/linux/-/blob/main/config.x86_64
- [ZRAM-GEN] systemd. zram-generator.conf(5).
  https://github.com/systemd/zram-generator/blob/main/man/zram-generator.conf.md
- [CHROMEOS-ZRAM] Chromium OS. `platform2/swap_management/swap_tool.cc`.
  https://chromium.googlesource.com/chromiumos/platform2/+/refs/heads/main/swap_management/swap_tool.cc
- [ANDROID-MEM] Android Developers. Memory management overview.
  https://developer.android.com/topic/performance/memory-management
- [ANDROID-ZRAMWB] Android Open Source Project. ZRAM writeback.
  https://source.android.com/docs/core/perf/zram-writeback
- [ANDROID-MMD] Android Open Source Project. Memory management daemon (mmd).
  https://source.android.com/docs/core/perf/mmd
- [POPOS-ZRAM] OMG! Ubuntu. Pop!_OS now enables zram support by default, 2023-01-12; and
  pop-os/default-settings pull request 163, "Auto-configure zram with optimal settings".
  https://www.omgubuntu.co.uk/2023/01/pop_os_zram-update ;
  https://github.com/pop-os/default-settings/pull/163
- [BAZZITE-ZRAM] Universal Blue. Bazzite,
  `system_files/desktop/shared/etc/systemd/zram-generator.conf`. https://github.com/ublue-os/bazzite
- [ARCHINSTALL] Arch Linux. archinstall, `installer.py` (`setup_swap`).
  https://github.com/archlinux/archinstall
- [UBUNTU-ZRAM] Ubuntu Discourse. Will Zram be enabled by default in 26.04?
  https://discourse.ubuntu.com/t/will-zram-be-enabled-by-default-in-26-04/73070
- [CACHYOS-ZRAM] CachyOS. CachyOS-Settings, `usr/lib/systemd/zram-generator.conf` and
  `usr/lib/udev/rules.d/30-zram.rules`. https://github.com/CachyOS/CachyOS-Settings
- [RPIOS-ZRAM] Raspberry Pi. Trixie: the new version of Raspberry Pi OS (release post; comment by
  Richard Oliver, 7 October 2025).
  https://www.raspberrypi.com/news/trixie-the-new-version-of-raspberry-pi-os/ ; and `rpi-swap`,
  `swap.conf(5)` (`Mechanism=auto`, `RamMultiplier`, `MaxSizeMiB`).
  https://github.com/raspberrypi/rpi-swap
- [AL2023-ZRAM] Amazon Web Services. Amazon Linux 2023 User Guide, System requirements (zram swap
  on instance types with less than 800 MB of RAM).
  https://docs.aws.amazon.com/linux/al2023/ug/system-requirements.html
- [ARSHAD21] Muhammad Raheel Arshad, Mehdi Hussain, Hasan Tahir, Sana Qadir, Faraz Iqbal Ahmed
  Memon and Yousra Javed. Forensic Analysis of Tor Browser on Windows 10 and Android 10 Operating
  Systems. IEEE Access 9 (2021), 141273 to 141294. doi:10.1109/ACCESS.2021.3119724.
- [TM-QLNX] Trend Micro. Quasar Linux (QLNX): a silent foothold in the software supply chain,
  4 May 2026.
  https://www.trendmicro.com/en/research/26/e/quasar-linux-qlnx-a-silent-foothold-in-the-software-supply-chain.html
- [CYBLE-SHADOWHS] Cyble. ShadowHS: fileless Linux post-exploitation framework, 30 January 2026.
  https://cyble.com/blog/shadowhs-fileless-linux-post-exploitation-framework/
- [ELASTIC-FILELESS] Ruben Groenewoud. Linux Detection Engineering: Fileless Execution. Elastic
  Security Labs, 1 September 2026.
  https://www.elastic.co/security-labs/threat-command/memfd-create-linux-fileless-execution
- [PFB19] Fabio Pagani, Oleksii Fedorov and Davide Balzarotti. Introducing the temporal dimension
  to memory forensics. ACM Transactions on Privacy and Security 22(2), article 9, 2019.
  doi:10.1145/3310355. https://www.s3.eurecom.fr/docs/tops19_pagani.pdf
- [VOL3] Volatility Foundation. Volatility 3, release 2.28.2: `volatility3/framework/layers/intel.py`
  (`Intel._translate`, `WindowsMixin._translate_swap`, `LinuxMixin`),
  `volatility3/framework/automagic/windows.py` (`WinSwapLayers`),
  `volatility3/framework/automagic/linux.py` (`LinuxIntelStacker`, `LinuxIntelVMCOREINFOStacker`),
  `volatility3/framework/symbols/generic/__init__.py` (`_add_process_layer`), and the Linux plugins
  quoted in section 1. https://github.com/volatilityfoundation/volatility3/tree/v2.28.2
- [VOL3-1088] Abyss Watcher. [2024] AArch64 support. Volatility 3 pull request 1088, opened
  2024-01-20, open as of 2026-12-11. https://github.com/volatilityfoundation/volatility3/pull/1088
- [VOL3-2080] Windows: read the software PTE layout from the kernel when resolving paged out
  pages. Volatility 3 pull request 2080, opened 2026-11-07, open as of 2026-12-11.
  https://github.com/volatilityfoundation/volatility3/pull/2080
- [DWARF2JSON] Volatility Foundation. dwarf2json (`--elf-types` merges a module's types).
  https://github.com/volatilityfoundation/dwarf2json
- [QEMU-DUMP] QEMU QMP reference, `dump-guest-memory`.
  https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html
- [LZ4-BLOCK] Yann Collet. LZ4 Block Format Description.
  https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md
- [RFC8878] Y. Collet and M. Kucherawy. Zstandard Compression and the 'application/zstd' Media
  Type. RFC 8878, February 2021. https://www.rfc-editor.org/rfc/rfc8878
- [VPC18] Volatility Foundation. Results from the (annual) 2018 Volatility contests (2nd place:
  Aleksander Østerud, MemoryDecompression).
  https://volatility-labs.blogspot.com/2018/11/results-from-annual-2018-volatility-contests.html
- [VPC19] Volatility Foundation. Results from the 2019 Volatility contests (2nd place: Blaine
  Stancill, Windows 10 Memory Compression).
  https://volatility-labs.blogspot.com/2019/11/results-from-2019-volatility-contests.html

## Appendix A: Use of AI tools

This entry was developed with Claude Code (Anthropic) as a coding and writing assistant. It helped
draft code, tests and this text, read kernel source across versions, and build the sample
pipeline. The author reviewed the code and the text and is responsible for them. Every
result in this paper is measured from the shipped samples against ground truth recorded
inside the guest (one exception: the side-effect check on an image without zram, which is not in
the download set); no output, sample or number was generated by a model. Commits made with
assistance carry a `Co-Authored-By` trailer.

## Appendix B: Where the numbers come from

All paths are in the repository; `results/` files are written by the scripts in `tools/`.

- Abstract, 6.3, section 9: `results/check_truth_A-6.8.json`, `check_truth_B-7.0.0-43.json`,
  `check_truth_C-6.1.json`, `check_truth_J-5.15.json` (and the `.txt` files with the per-kind rows); the
  totals (49,448 swapped pages, 65,536 marker pages, 37,086 objects) and the per-sample resident pages
  and slot states in `results/real_images.json` (`tools/real_images.py`).
- 6.2 samples, sizes, SHA-256, sample D workload and per-process truth: `docs/samples.md`, the truth
  archives of the samples and `results/before_after.json`; compressed sizes in
  `results/samples_release.tsv`.
- 6.3 `linux.zram.Devices` against `mm_stat`: `results/before_after.json` (A, D) and
  `results/real_images.json` with `results/*.linux.zram.Devices.txt` (B, C, J).
- 6.4 version-specific findings: section 6.4 itself and the tests and real-kernel fixtures in
  `tests/test_kernels_bc.py`.
- 6.5: `results/before_after.json`, `before_after_develop.json`, `bash_rows_D.json`,
  `side_effects.json`.
- 5.4 and 6.6: `results/bench_codecs.json`, `timings.tsv`, `check_truth_*.json` (the latest run;
  `check_truth_A.json` is an earlier run on A, 2,130 pages per second), `perf_review_fixes.json` and
  `timings_review_fixes.tsv` (the code before and after the review fixes, interleaved on one
  machine). Ratios are means of the two runs.
- 5.3 vectors, 6.7 tests and eras: `results/repo_facts.json`.
- Abstract, 4.9, 6.8 and section 9 (shmem files): `results/check_shmem_U3-probe-6.1.json`,
  `check_shmem_U3-probe-6.8.json`, `check_shmem_U3-probe-7.0.json` (`tools/check_shmem.py`), with
  the totals (19 objects, 9,579 pages, 7,971 swapped, 10 memfds, stock 1,096 / 0) in
  `results/u1u3_summary.json` (`tools/u1u3_summary.py`). The probe objects, `mincore` truth,
  `memory.reclaim` output, THP settings and the pagemap observation of section 4.9 are in the
  probes' truth archives (`probe.json`, `truth.json`, `truth.after.json`, `summary.txt`,
  `thp_settings.txt`).
- Abstract, 4.10, 6.9 and section 9 (owners): `results/check_owners_A-6.8.json`,
  `check_owners_B-7.0.0-43.json`, `check_owners_C-6.1.json`, `check_owners_J-5.15.json`,
  `check_owners_U3-probe-*.json` (`tools/check_owners.py`); totals (57,419 pages, 73,736 used slots,
  1 unattributed) in
  `results/u1u3_summary.json`. YARA: `results/check_yara_D-6.8.json` (`tools/check_yara.py`).
  Regression of section 6.9: `results/u1u3_regression.json`.
- Abstract, 6.10 and every other statement about sample F: `results/fileless_F-fedora44.json`
  (`tools/check_fileless.py`, `tools/fileless_summary.py`).
- 6.11 and every other statement about sample M: `results/merlin_M-fedora44.json`.
- Results at a glance: the files listed here for the section each row names; the bash rows are
  in `results/side_effects.json`.
- Section 8 excerpts: `results/B-7.0.0-43.linux.zram.Devices.txt`, `results/side_effects.json`,
  `results/D-6.8.linux.zram.Coverage.txt`.
- Age of the result files: all but `repo_facts.json` (2026-12-25), `shmem_dump_first_run.tsv` (2026-12-30),
  `image_checks.txt` and `merlin_M-fedora44.json` (2026-12-31) date from 2026-12-11 (commits:
  `git log -- results/<file>`). Those of section 6.5 and `timings.tsv` are from commit `cdf5053`; 13
  commits that touch `plugins/` came in after it that day, and those files were not written again.
  Later checks: a rerun of `before_after.py` and `bash_rows.py` one plugin commit before the last of
  the 13 gave the same counts (output not kept); `timings_review_fixes.tsv` (identical output of four
  timed commands before and after the review fixes); `peak_memory_D-6.8.json` (the YARA rule over
  every process of D: 70 hits stock, 4,006 with the final layer). The sample J files postdate the 13.
  Four more commits (2026-12-24 and 25: lost index parts, large folios on 5.15, very sparse files) change
  the shmem reader, not the layer. The images were run again after them, at commit `2b07b46`
  (`results/image_checks.txt`): sample D's table (section 6.5), the probe files (6.8) and the slot
  owners (6.9) give the same counts, and `ShmemFiles` and `ShmemPages` print the same as before them
  on six images.
