# zram for Volatility 3

A Volatility 3 translation layer and plugins that make Linux **zram** pages (compressed swap held in
RAM, on the zsmalloc allocator) readable to every existing Linux plugin. Without it, Volatility 3
treats a page swapped to zram as missing; with it, the page is decompressed on demand and read like
any resident page. No framework patch and no change to any plugin: only `-p zram-vol3/plugins`.
It also reaches what no page table points at: **files in tmpfs, `/dev/shm` and memfds** (where
fileless payloads are staged) whose pages were swapped to zram, and the **owners of the zram
slots** (process and address, or file and page, plus the memory cgroup).

Prior work: Richard and Case (DFRWS 2014) made compressed pages readable in Volatility 2 on Mac OS X
and on Linux 3.11 zswap (LZO pages in zbud storage); they did not cover zram or zsmalloc. This
entry adds zram on zsmalloc in Volatility 3: a layer transparent to every plugin across five
kernel versions (5.15 to 7.0, each layout read from the image's own symbol file, so no list of
supported builds), current compressors, tmpfs, `/dev/shm` and memfd recovery, and slot owners
("Prior work" below, with the other tools that read zram).

Results (2026-12-11), on real memory images of kernels **5.15, 6.1, 6.8, 7.0** and **6.19** (stock
Fedora 44). Same Volatility 3, same command; "stock" adds `--zram-disable`:

| What the investigator asks | Stock | With this entry | Ground truth (guest) |
|---|---|---|---|
| Attacker's bash history (sample D, the defaults of Ubuntu's `systemd-zram-generator` package) | 0 of 14 commands | **14 of 14**, with timestamps | 14 typed |
| YARA rule on an idle implant (D) | 70 hits | **4,006** | 4,006 |
| `linux.proc.Maps --dump` of the implant: non-zero pages | 2,381 | **3,671** | 2,419 resident, 1,305 swapped |
| Fileless payloads on stock Fedora 44 (sample F, Cloud image, zram as Fedora ships it; pages pushed out by `stress-ng`, then a `memory.reclaim` on the stager's unit): memfd-launched ELF (PUMAKIT style), deleted `/dev/shm` ELF (BPFDoor style), tmpfs blob; pages equal to the staged files | 0 of 490; memfd not listed | **490 of 490**, file SHA-256 equal | 490 staged, all in zram |
| A **real** red-team agent on the same stock Fedora 44 (sample M): the unmodified Merlin agent (`Ne0nd0g/merlin-agent`, GPLv3) run fileless from a memfd, pages pushed to zram | memfd not listed; `proc.Maps --dump` does not reproduce it | **rebuilt byte-exact, file SHA-256 equal to the real binary** (3,073 of 3,095 pages from zram, the other 22 are the binary's zero pages) | the real agent, SHA-256 `cee7b2ea…` |
| memfd, `/dev/shm` and tmpfs files on 6.1, 6.8, 7.0 (19 staged files) | 0 of 10 memfds listed, 0 swapped pages | **9,579 of 9,579** pages, 7,971 from zram | fill-time SHA-256 |
| Swapped process pages on four kernels (LZO-RLE, LZ4, Zstandard) | unreadable | **49,448 of 49,448** | fill-time SHA-256 and pagemap |
| Owner of each swapped page, seven images | not available | **57,419 of 57,419** | marker PID and address, file and index |
| Side effects on an image without zram (37 stock plugins; that image is not in the download set) | | 37 of 37 identical | |

Reach: swap on zram is on by default on Fedora (since Fedora 33), ChromeOS, Pop!_OS, Bazzite,
CachyOS and, since its Debian 13 based release, Raspberry Pi OS; Amazon Linux 2023 turns it on for
EC2 instances with less than 800 MB of RAM, and Android uses zram as its swap mechanism (sources in
the paper, "Where zram is deployed"). Servers mostly do not use it (Ubuntu, Debian, Amazon Linux
2023 above 800 MB), with one exception that matters: the stock Fedora Cloud image ships with it on
(sample F). Where it is on, every existing Volatility 3 Linux plugin reads through the layer with
no extra step: add `-p zram-vol3/plugins` (x86-64 images today).

The full write-up is [`docs/paper.md`](docs/paper.md) ([PDF](docs/paper.pdf)); its last section
says why this entry should win. Every measured result below comes from a file in `results/` or
from the samples' truth archives (see "Reproducing the numbers").

## Smallest try, scored against the guest

Six files written to memfds, `/dev/shm` and tmpfs on Debian 12 (kernel 6.1), then pushed to zram.
74,612,572 bytes to download, 2,164,394,051 once unpacked. From an empty folder on Linux or WSL:

```
python3 -m venv venv && . venv/bin/activate
pip install volatility3==2.28.2 lz4 zstandard yara-python
git clone https://github.com/AbrahamPaulJ/zram-vol3
for f in SHA256SUMS U3-probe-6.1.elf.xz U3-probe-6.1.truth.tar.xz 6.1.0-58-cloud-amd64.json.xz; do
  curl -fLO https://github.com/AbrahamPaulJ/zram-vol3/releases/download/samples-2026-12/$f; done
grep -E 'U3-probe-6.1|6.1.0-58' SHA256SUMS | sha256sum -c
xz -d U3-probe-6.1.elf.xz && tar xf U3-probe-6.1.truth.tar.xz
mkdir -p S/61 cache && cp 6.1.0-58-cloud-amd64.json.xz S/61/

vol -p zram-vol3/plugins -s S/61 -f U3-probe-6.1.elf linux.zram.ShmemFiles --swapped
python3 zram-vol3/tools/check_shmem.py U3-probe-6.1.elf S/61 U3-probe-6.1 --cache-path cache --no-stock --json score.json
```

The last command rebuilds the six files and compares every page with the SHA-256 the guest recorded
when it wrote them: 3,109 of 3,109 pages equal, 2,048 of them read back from zram. The first `vol`
run on a kernel takes minutes, not seconds, while Volatility builds its symbol cache; later runs reuse it.

## Quick start (sample D)

From an empty folder on Linux or WSL (Windows: the notes under "Install"). Sample D with its
symbol file is 306,062,764 + 3,334,976 bytes to download and 2,164,459,643 bytes once unpacked:

```
python3 -m venv venv && . venv/bin/activate
pip install volatility3==2.28.2 lz4 zstandard yara-python
git clone https://github.com/AbrahamPaulJ/zram-vol3
for f in SHA256SUMS D-6.8.elf.xz D-6.8.truth.tar.xz 6.8.0-147-generic.json.xz toy_implant.yar; do
  curl -fLO https://github.com/AbrahamPaulJ/zram-vol3/releases/download/samples-2026-12/$f; done
grep -E 'D-6.8|6.8.0-147|toy_implant' SHA256SUMS | sha256sum -c
xz -d D-6.8.elf.xz && mkdir -p S/68 && cp 6.8.0-147-generic.json.xz S/68/

vol -p zram-vol3/plugins -s S -f D-6.8.elf linux.zram.Devices
vol -p zram-vol3/plugins -s S -f D-6.8.elf linux.bash.Bash --pid 1436
vol -p zram-vol3/plugins -s S -f D-6.8.elf --zram-disable linux.bash.Bash --pid 1436   # the stock view
vol -p zram-vol3/plugins -s S -f D-6.8.elf linux.zram.Coverage --pid 1436 1462 700
```

`linux.bash.Bash` prints the attacker's 14 commands (and one row of heap data, explained in the
next section); the stock run prints none of them.
`--zram-disable` is an automagic option, so it goes before the plugin name. Most of each run's
time is Volatility loading the symbol file (timings in the next section). On your own image the
commands are the same once its symbol file includes zram's types (one `dwarf2json` command, under
"Samples and symbols"). The other eight samples, Windows and `develop` are under "Install" and
"Samples and symbols".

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
the earlier and the current layer printed identical output.

| Plugin | Stock | With the layer | Earlier version of the layer |
|---|---|---|---|
| `linux.bash.Bash --pid 1436` | 16.7 / 16.4 s | 20.7 / 19.8 s | 20.8 / 20.3 s |
| `linux.vmayarascan --pid 1462` | 18.4 / 16.5 s | 19.6 / 19.4 s | 35.4 / 32.1 s |
| `linux.pslist` (reads no swapped page) | 16.2 / 15.6 s | 17.4 / 17.3 s | 16.3 / 16.4 s |
| `linux.zram.Coverage --pid 1396` on sample A | | 20.3 / 19.7 s | 55.2 / 53.8 s |

With the layer, bash also has work stock does not: it parses the 15 recovered entries from heap pages
that stock reads as missing. Between 1 and 2 s is fixed cost (the `linux.pslist` row): finding the
swap areas and then making Volatility forget the types it resolved for that (see "No side effects"
below).

Memory use (`results/peak_memory_D-6.8.json`, `tools/peak_memory.py`): `linux.vmayarascan` over
every process of sample D peaks at **843 MiB resident with the layer, 1,041 MiB with stock
Volatility** (WSL 2, highest of 3 runs each; 36.2 s and 29.7 s median). Most of it is Volatility's
own: the kernel's ISF is loaded twice, and its `read` cache keeps the last 512 results whatever
their size, so whole-VMA reads piled up there. The layer's reads above 64 KiB now go to one
64 MiB cache instead (before that change: 1,052 MiB, 36.7 s, same rows), and its own caches are
bounded (16 MiB of decompressed pages per zram device).

## No side effects

With the layer installed, the only pages that change are those behind a zram swap entry.
`tools/side_effects.py` runs 37 stock Linux plugins with and without `--zram-disable` and compares
every output line (`results/side_effects.json`):

| Image | Identical | Differ | What differs |
|---|---|---|---|
| an image without zram (`sample1` in the results file; not in the download set) | 37 of 37 | 0 | |
| sample D | 33 of 37 | 4 | lines added, none lost: `linux.bash.Bash` +15 rows (the recovered history); `linux.envars.Envars` +7 lines, the environment of `(sd-pam)` (PID 869), whose stack page is in zram; `linux.library_list.LibraryList` 78 lines stock, 313 with the layer. `linux.malware.malfind.Malfind` lists the same regions; 4 hexdump lines that stock shows as zeros now show the page's bytes |

- The kernel layer keeps the class the framework chose: QEMU dumps get a plain `Intel32e` from the
  VMCOREINFO stacker, so the layer becomes `ZramIntel32e`; banner-stacked dumps get
  `LinuxZramIntel32e`. PROT_NONE pages and the physical address mask behave as in stock Volatility.
- Reading `swap_info[]` makes Volatility resolve a large part of the kernel's types, and it keeps
  resolved types for good. Plugins that attach their own classes later (`linux.ip` does, for
  `net_device`) would then get plain structures, so the automagic makes the symbol space forget
  them again.

## Fileless payloads: tmpfs, `/dev/shm` and memfd pages in zram

Attackers stage payloads where a disk scan never looks. MITRE ATT&CK
[T1027.011](https://attack.mitre.org/techniques/T1027/011/) (Fileless Storage) names Linux shared
memory directories such as `/dev/shm`, "mapped directly to RAM and not stored on the disk".
Elastic Security Labs reports [BPFDoor](https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor)
copying itself into `/dev/shm` and [PUMAKIT](https://www.elastic.co/security-labs/declawing-pumakit)
running its payloads from `memfd_create` files (`/memfd:tgt (deleted)`). These files are shmem
pages, and an idle one is swapped like any other memory: into zram. Its page table entries are
then cleared and the swap entry is kept only in the file's own page index (an XArray), so the
layer above cannot reach it, and neither can stock Volatility:

- `linux.pagecache.Files` does not list memfds at all (they live on the kernel's internal
  `shm_mnt`, which no mount namespace shows);
- `linux.pagecache.InodePages` returns only resident pages: given the inode, it recovers 0 swapped
  shmem pages on every kernel, and on 6.1 it aborts on a partly resident 2 MiB folio.

`linux.zram.ShmemFiles` lists every file on every shmem superblock (tmpfs mounts, `/dev/shm`,
memfds, SysV shared memory, shared anonymous memory) with its holder PIDs, and `--dump` rebuilds
the file from its resident pages and the pages decompressed from zram. Each row counts the pages
that were resident, swapped, recovered and unreadable, and the holes (pages never allocated);
`--dump` writes zeros for holes and unreadable pages, and the file's SHA-256 is withheld when a
page could not be read. If part of the file's page index itself is lost (an XArray node that
cannot be read or no longer belongs to the file, as on a smeared image), the pages under it count
as unreadable, never as holes, and a warning names the file. A file with more than 64 GiB of holes
is listed with its counts, but neither hashed nor written. `linux.zram.ShmemPages` gives the source
of each page (resident, zram, swap cache, disk swap, unknown swap type, unreadable) and its own
SHA-256, and one row, `index unreadable`, for each lost part of an index.

Evaluated on three probe images: a process in its own systemd unit writes six objects (a 2 MiB
memfd, a memfd holding an ELF, a closed `/dev/shm` file, a file on a fresh tmpfs, a 4 MiB memfd and
a 4 MiB file on a `huge=always` tmpfs; on 7.0 also a memfd under the 64 kB mTHP setting), each
4 KiB page with known content and its SHA-256 recorded at fill time, then reclaims its cgroup into
zram. `tools/check_shmem.py` hashes every page of each file `--dump` wrote
(`results/check_shmem_U3-probe-*.json`, summed in `results/u1u3_summary.json`):

| Probe image | Files found | Pages = fill-time SHA-256 | of them from zram | Resident / swapped = guest's `mincore` | Stock: memfds listed, swapped pages recovered |
|---|---|---|---|---|---|
| 6.1 (Debian 12) | 6 of 6 | **3,109 / 3,109** | 2,048 / 2,048 | 3,109 / 3,109 | 0 of 3, 0 |
| 6.8 (Ubuntu 24.04) | 6 of 6 | **3,107 / 3,107** | 2,560 / 2,560 | 3,107 / 3,107 | 0 of 3, 0 |
| 7.0 (Ubuntu 24.04 HWE) | 7 of 7 | **3,363 / 3,363** | 3,363 / 3,363, of which 2,048 in 2 MiB swap entries | 3,363 / 3,363 | 0 of 4, 0 |

- On 7.0 a 2 MiB shmem folio is swapped whole, as one order-9 swap entry plus sibling slots; stock
  Volatility's XArray walker drops swap entries and aborts the file on siblings. On 6.1 the huge
  file is half resident as one 2 MiB folio, half in zram.
- The memfds are found with their holder PID; the closed `/dev/shm` and tmpfs files, held by no
  process, through the shmem superblocks and `shmem_swaplist`.
- `ShmemFiles --dump` takes 19.6 / 40.8 / 37.9 s per image (6.1 / 6.8 / 7.0, whole `vol` run, warm
  symbol cache). The first run on a kernel, with an empty cache, took 126.4 / 219.6 / 281.9 s
  (`results/shmem_dump_first_run.tsv`).

```
vol -p zram-vol3/plugins -s S -f U3-probe-7.0.elf linux.zram.ShmemFiles --swapped
vol -p zram-vol3/plugins -s S -f U3-probe-7.0.elf -o out linux.zram.ShmemFiles --path /dev/shm/u3probe-shm.bin --dump
vol -p zram-vol3/plugins -s S -f U3-probe-7.0.elf linux.zram.ShmemPages --pid 1559
```

**A real red-team agent, not a look-alike (sample M).** To show the plugins on a genuine tool rather than a benign
stand-in, the unmodified Merlin agent (`Ne0nd0g/merlin-agent`, `merlinAgent-Linux-x64`, GPLv3) was run fileless on
the same stock Fedora 44: `memfd_create` then `execveat(fd, AT_EMPTY_PATH)`, so it runs as `/memfd:mrl-tgt
(deleted)` with no file on disk, and its pages were pushed to zram. `linux.zram.ShmemFiles --dump` rebuilds the
implant from the inode's page index and its swapped pages in zram, and the recovered file's SHA-256 equals the
original binary (`cee7b2ea…`). Stock Volatility 3 neither lists the memfd (it is on `shm_mnt`) nor reconstructs it
from the process maps. 3,073 of the agent's 3,095 pages came straight from compressed zram; the other 22 are the
binary's all-zero pages, whose zram slots the forced reclaim left unbacked, so the plugin flags them (its per-file
SHA-256 column is withheld) and writes them as the zeros they are, leaving the dumped file byte-exact. Detail and
the honest caveat are in [`docs/samples.md`](docs/samples.md) (sample M) and `results/merlin_M-fedora44.json`. The
agent was run only inside the throwaway offline VM. Because recovering it is the point, sample M's memory image
necessarily contains the agent's own pages; the agent is the unmodified Merlin agent (GPLv3), publicly available
upstream, and is provided here only as the subject of a forensic memory sample, with attribution and a source
pointer (licence note below), never as a standalone binary.

## Who owns a zram slot: `linux.zram.Slots` and `linux.zram.YaraScan`

`linux.zram.Slots` reads every used slot of every zram device without starting from a process and
names its owner: the process and virtual address whose swap PTE points at it, or the shmem file
and page index whose XArray holds it, and the memory cgroup the slot was charged to (`swap_cgroup`,
in every layout from 5.15 on, and Fedora's `mem_cgroup_ids`; 7.2 removed `swap_cgroup_ctrl` in commit
4e8e1c498de9, so from 7.2 the cgroup column is `NotAvailable`). `linux.zram.YaraScan` runs a YARA
rule over every slot and prints each hit with that owner. `tools/check_owners.py`
(`results/check_owners_*.json`):

| Image | Swapped truth pages with the right owner | Slot SHA-256 = fill time | cgroup of those slots |
|---|---|---|---|
| A (6.8), marker PID 1396 + exact address | **12,260 / 12,260** | 12,260 | `/system.slice/zmarker.service` |
| B (7.0), marker PID 1411 | **12,285 / 12,285** | 12,285 | same |
| C (6.1), marker PID 633 | **12,800 / 12,800** | 12,800 | same |
| J (5.15), marker PID 1297 | **12,103 / 12,103** | 12,103 | same |
| U3 probes 6.1 / 6.8 / 7.0, file + page index | **2,048 / 2,560 / 3,363**, all | all | `/system.slice/u3probe.service` |

Of the 73,736 used slots on these seven images, 73,735 are accounted for: a process or a shmem
file owns each, except 15 that are swap headers (slot 0 of each device). The remaining one (on the
6.1 probe, charged to the probe's cgroup) is referenced by no PTE and no file, and is reported as
`unattributed` (cause not traced).

YARA over every slot of sample D (`tools/check_yara.py`, `results/check_yara_D-6.8.json`):
`linux.zram.YaraScan` finds **3,936** hits, each with its process owner. Stock
`linux.vmayarascan.VmaYaraScan` through the layer finds 4,006, of which 3,936 are on swapped pages:
**the same 3,936 (PID, address, rule, string), 0 found by only one of them**. The other 70 are on
resident pages, which YaraScan does not scan. It scans slots, not processes, so a hit whose owner
cannot be named is still reported (owner `unattributed`).

## Scope

Where zram is deployed is in the first section ("Reach"). On an image without zram every
plugin's output is unchanged ("No side effects" above). The case this is built for is a machine
with an idle shell, agent or implant whose pages were reclaimed before acquisition.

Out of scope, with reasons:

- **zswap** (a compressed cache in front of a disk swap device) is a separate subsystem with its own
  tree; not read.
- **arm64**: Volatility 3 has no AArch64 Linux support yet (pull request 1088 is open), so Android
  images cannot be loaded at all; the swap PTE decoding here is x86_64 only.
- **Kernels before 5.15**: the slot layouts from 5.15 on are covered (5.15 on a real Ubuntu 22.04
  image, sample J).
- **Live acquisitions**: a page that moved between zram and RAM during acquisition is smeared like
  any other page (paper, "Smear in live acquisitions"). The samples here are consistent QEMU dumps.

## Install

Tested on Ubuntu 24.04 (WSL 2), Python 3.12, in a fresh virtual environment, with Volatility 3
**2.28.2 from PyPI** and with **`develop`** (2.29.0, commit `d65e75a`):

```
python3 -m venv venv && . venv/bin/activate
pip install volatility3==2.28.2 lz4 zstandard yara-python
# or, for develop: pip install git+https://github.com/volatilityfoundation/volatility3@develop lz4 zstandard yara-python
git clone https://github.com/AbrahamPaulJ/zram-vol3
```

- `lz4` and `zstandard` are optional: without `lz4` a pure-Python LZ4 decoder is used; without
  `zstandard` (or Python 3.14's `compression.zstd`) zstd pages are reported as unreadable. LZO and
  LZO-RLE, the kernel default, need nothing extra.
- `yara-python` (or `yara-x`) is only for `linux.zram.YaraScan` and the `linux.vmayarascan`
  example below.
- The unit tests also need `pip install pytest`.
- Windows (PowerShell; tested with Python 3.11 and release 2.28.2: every Quick start command, the
  plugins and the unit tests): `python -m venv venv; venv\Scripts\activate`, then the same `pip`
  and `vol` commands. Windows has no `sha256sum` or `xz`: check a download with
  `Get-FileHash -Algorithm SHA256 FILE`, decompress an image with 7-Zip or
  `python -c "import lzma, shutil; shutil.copyfileobj(lzma.open('D-6.8.elf.xz'), open('D-6.8.elf', 'wb'))"`,
  and unpack a truth archive with the built-in `tar -xJf` (on sample F's archive `tar` reports two
  errors: two links under `vol/u3dir` point outside the archive; every file is extracted and
  nothing reads those links). The `tools/*.sh` scripts need bash (WSL).

## Samples and symbols

Ten memory images, each a QEMU `dump-guest-memory` ELF core of a throwaway 2 GiB guest, with its
symbol file (ISF), the ground truth recorded inside the guest and SHA-256 sums: A to D and J (5.15)
for the layer, the three U3 probe images for the shmem plugins and slot owners, F, a stock Fedora 44
image with a fileless-staging scenario, and M, the same stock Fedora 44 with a real, unmodified public
red-team agent (the Merlin agent) run fileless from a memfd. Download: the GitHub release
[`samples-2026-12`](https://github.com/AbrahamPaulJ/zram-vol3/releases/tag/samples-2026-12) (`SHA256SUMS` included). What each sample proves and the
output to expect: [`docs/samples.md`](docs/samples.md).

```
# every file (total size below the sample table):
gh release download samples-2026-12 --repo AbrahamPaulJ/zram-vol3 && sha256sum -c SHA256SUMS
# or one sample without gh, for example D with its ISF and truth (the Quick start does this):
for f in SHA256SUMS D-6.8.elf.xz D-6.8.truth.tar.xz 6.8.0-147-generic.json.xz toy_implant.yar; do
  curl -fLO https://github.com/AbrahamPaulJ/zram-vol3/releases/download/samples-2026-12/$f; done
grep -E 'D-6.8|6.8.0-147|toy_implant' SHA256SUMS | sha256sum -c
```

| Sample | Kernel | zram | Image bytes (download, xz) | sha256 of the image |
|---|---|---|---|---|
| `A-6.8.elf` (lab) | Ubuntu 24.04, 6.8.0-147-generic | three devices: lzo-rle, lz4, zstd | 2,164,459,643 (117,434,660) | `884503350cc40b2cc9f7f5abf50dac88d03a3b73b9bf5239acf2692d5e97d875` |
| `B-7.0.0-43.elf` (lab) | Ubuntu 24.04 HWE, 7.0.0-43-generic | as A | 2,164,459,643 (762,541,736) | `d3ce568125f75a02ba148e64e2943f8fc33bb540882843dc6c1ada0d5a3672c8` |
| `C-6.1.elf` (lab) | Debian 12, 6.1.0-58-cloud-amd64 | as A | 2,164,394,051 (158,547,828) | `256beec2f22394618312ca9df33d1921a81484b915014dd2c0f119980b8cce14` |
| `D-6.8.elf` (scenario) | Ubuntu 24.04, 6.8.0-147-generic | Ubuntu's `systemd-zram-generator` defaults | 2,164,459,643 (306,062,764) | `ec6f439ba83c345febd7ac64c10dcf0ecbf2dc9cd28b95f9231620be18fbb017` |
| `U3-probe-6.1.elf` (U3 probe) | Debian 12, 6.1.0-58-cloud-amd64 | one device, lzo-rle | 2,164,394,051 (74,612,572) | `56acca707c62452942fc515c9e49b7a39b8da73dc40d90ea6b9091d92181a5c1` |
| `U3-probe-6.8.elf` (U3 probe) | Ubuntu 24.04, 6.8.0-147-generic | as above | 2,164,459,643 (109,039,236) | `23578a2cf514cb12439b1d0893ce64c9f309233378990648119067b38ddb850b` |
| `U3-probe-7.0.elf` (U3 probe) | Ubuntu 24.04 HWE, 7.0.0-43-generic | as above | 2,164,459,643 (141,756,144) | `9f471b5cdada3e732a231a267fa726b4ab82f882877d0b4c91d862e758fd2239` |
| `F-fedora44.elf` (stock Fedora, fileless scenario) | Fedora 44, 6.19.10-300.fc44.x86_64 | Fedora's `zram-generator-defaults`: one device, lzo-rle | 2,164,459,643 (122,768,844) | `b244d283e203d4799153f8814fcc3d7f551f9bbe0e34632b4557d7564de5f2b7` |
| `M-fedora44.elf` (stock Fedora, real agent fileless) | Fedora 44, 6.19.10-300.fc44.x86_64 | as F | 2,164,459,643 (98,349,396) | `5bd2974b1bf90297e4b5a38813f3bd0d834a851b785fc53427ac0cc7cc57a842` |
| `J-5.15.elf` (lab) | Ubuntu 22.04, 5.15.0-203-generic | as A | 2,164,459,643 (180,820,364) | `920b4f776eb571c17064fe5686f88c3029ea69f18ae7e10d3e1ad85cf7631401` |

Each image is shipped xz-compressed (`*.elf.xz`); run `xz -d` first.
[`docs/samples.md`](docs/samples.md) gives the unpack commands and the layout the commands below
use: `S` holds the ISFs, `T` the truth folders. The whole set, with ISFs, truth archives and
`SHA256SUMS`, is 2,006,709,565 bytes (`results/samples_release.tsv`) for the A-to-F set; sample M adds
99,169,756 bytes, for 2,105,879,321 in all (`results/merlin_M-fedora44.json`).
The ISF must include
zram.ko's types (zram is a module), so each kernel comes with its own symbol file (the probes share
the ISFs of C, A and B; F and J have their own, and M shares F's Fedora 44 ISF). Pass the directory that holds it with `-s` (or copy it
under `volatility3/symbols/linux/`). Volatility picks the ISF whose banner matches the image, so
`-s S` works for every sample even with all five ISFs below it.

To build an ISF for your own image:
`dwarf2json linux --elf vmlinux --elf-types zram.ko --system-map System.map | xz > symbols/linux/NAME.json.xz`.
If the ISF has no zram types, Volatility runs as usual and logs that command.

## Real images: every marker page checked (samples A, B, C, J)

Each lab image has three zram swap devices at equal priority (lzo-rle, lz4, zstd) and a marker
process with 16,384 pages whose SHA-256 was recorded in the guest at fill time; the guest's pagemap
was read right before the dump. `tools/check_truth.py` reads every page through the process layer
Volatility builds and compares both the swap entry and the page hash (`results/check_truth_*.json`,
summed in `results/real_images.json`):

| Sample | Kernel | Swapped pages, hash = fill time | lzo-rle / lz4 / zstd | zsmalloc objects (encoding) | Read rate |
|---|---|---|---|---|---|
| A | 6.8 (Ubuntu 24.04) | **12,260 / 12,260** | 4,137 / 4,049 / 4,074, all verified | 9,195 (V1), 129 span two pages | 2,560 pages/s |
| B | 7.0 (Ubuntu 24.04 HWE) | **12,285 / 12,285** | 4,187 / 4,155 / 3,943, all verified | 9,214 (V2, `zpdesc`), 164 span | 1,971 pages/s |
| C | 6.1 (Debian 12) | **12,800 / 12,800** | 4,096 / 4,608 / 4,096, all verified | 9,600 (V1, zsmalloc as a module), 94 span | 4,393 pages/s |
| J | 5.15 (Ubuntu 22.04) | **12,103 / 12,103** | 4,032 / 4,074 / 3,997, all verified | 9,077 (V1, zsmalloc built in), 93 span | 4,360 pages/s |
| **Total** | four kernels | **49,448 / 49,448** | | 37,086 objects, 480 span | |

- All 65,536 marker pages (resident and swapped) match their fill-time hash; 0 failures.
- The swap entry decoded from each PTE equals the guest's pagemap for every swapped page.
- The encoding column is not a count of independent confirmations: an object with index 0 (every
  huge object, and the first of each zspage) decodes the same under V1 and V2. The objects with a
  nonzero index, which only one encoding decodes, number 6,042 / 6,078 / 6,268 / 5,929 on A / B / C / J
  (`encodings_index_above_0`).
- The swap cache was checked for every swapped page: 0 hits (the marker was idle). On 7.0 the swap
  cache is the per-cluster swap table, read as such.
- `linux.zram.Devices` equals the guest's `mm_stat` on every device of A, B, C, D and J (same-filled,
  huge, compressed bytes, pool pages; on B, C and J also pages stored): `results/real_images.json`
  (B, C, J) and `results/before_after.json` (A, D).
- Read rate: swapped pages read cold through the process layer, page walk included. B and C shared
  the machine with other Volatility jobs, so treat the column as indicative.

The first runs on B and C failed, and the fixes are what made them pass: dwarf2json types
`swap_info` as an unsized array on both, so the layer was silently not installed on C (now indexed
by hand up to `nr_swapfiles`); `inuse_pages` is an `atomic64_t` on 7.0; the kernel version now
comes from the ISF's own banner; and 7.0's swap cache is the swap table, not `swapper_spaces`.
Details: paper, "Version-specific findings".

## How a swapped page is read

1. The page walk ends in a non-present PTE holding a swap entry: type in bits 59..63, offset stored
   inverted in bits 9..58 (L1TF mitigation).
2. The kernel layer's `_translate` maps that to `swap_layers/swap_layers<type>`, a `ZramSwapLayer`,
   at byte `offset * 4096`. Types without a zram layer raise the framework's
   `SwappedInvalidAddressException` (disk swap) or the original page fault (migration, hwpoison,
   device and marker entries).
3. `ZramSwapLayer` checks the swap cache first (`swapper_spaces[type][offset >> 14]`, an XArray, or
   on 6.18 and later the swap table of the slot's cluster, folio pointers to 7.0 and PFN entries
   from 7.1), because a page there is the current copy, but only if the folio's `PG_uptodate` is
   set: a folio whose swap-in read has not finished is not the page yet. Otherwise it reads
   `zram->table[offset]`.
4. Same-filled slots expand their 8-byte word; huge slots are stored raw; compressed slots go through
   zsmalloc (handle, obj, `struct page`, zspage, size class, object header check, second page if the
   object spans) and the device's algorithm.

## What works

| Part | State |
|---|---|
| Kernels on real images | 5.15 (Ubuntu 22.04), 6.1 (Debian 12), 6.8 (Ubuntu 24.04), 7.0 (Ubuntu 24.04 HWE): every marker page verified (above). 6.19 (Fedora 44, sample F): every staged file and buffer page verified, and its own 16,384-page marker (`vol/check_truth.txt` in the sample's truth archive) |
| Kernels in synthetic tests | 9 synthetic kernel eras from 5.15 to 7.x, including 46-bit physical address builds and the obj encoding of 7.3+ |
| Pure-Python LZO1X and LZO-RLE decoder | Written from the kernel's `Documentation/staging/lzo.rst`. Passes the vectors from the kernel's own `lib/lzo/lzo1x_compress.c` (built as a userspace harness) and from liblzo2 |
| lz4 / lz4hc, zstd, deflate | `lz4` package or a pure-Python block decoder; `zstandard` (or `compression.zstd` on Python 3.14+); `zlib`. A missing package is reported, never guessed |
| x86_64 swap PTE decoding | `__swp_type` / `__swp_offset` with the L1TF inverted offset |
| zsmalloc object reader | Three obj encodings (up to 6.8, 6.9 to 7.2, 7.3+), each for 52- and 46-bit physical address builds, objects spanning two pages, huge zspages; every object's `handle \| OBJ_ALLOCATED_TAG` header is checked and the encodings are retried until one matches |
| zram slot decoding | Compressed, same-filled, huge, written back, empty; flag bits and `ZRAM_FLAG_SHIFT` come from `enum zram_pageflags` in the ISF; recompression priority selects the algorithm |
| Layers and automagic | `ZramSwapLayer`; `ZramIntel32e` / `LinuxZramIntel32e`; the `LinuxZramSwap` automagic finds zram swap areas from `swap_info[]` and installs the layers; process layers inherit them; `--save-config` / `-c`, `-r json` and volshell work with it |
| shmem, tmpfs and memfd files | Every shmem superblock (`super_blocks`, `s_type == &shmem_fs_type`, including the internal `shm_mnt`) and `shmem_swaplist`; an XArray walker that keeps swap value entries, folds sibling slots into large entries (order 9 on 7.0), checks that each node belongs to the file and reports every part it could not read; page j of a swap entry read through the zram layer at offset + j, swap cache first; paths from dentries plus `linux.mountinfo` (tmpfs inode numbers repeat across mounts, so files are keyed by inode address) |
| Slot owners | Swap PTEs of every task with an `mm` (each `mm` once) and swap entries of every shmem file; cgroup from `swap_cgroup_ctrl` in both layouts (page array up to 6.13, flat array from 6.14 until 7.2 removed it), id mapped through `mem_cgroup_idr`, `mem_cgroup_ids` (Fedora) or `mem_cgroup_private_ids` (7.0) and checked against `mem_cgroup.id` |
| Swap cache | `swapper_spaces` XArray (a point lookup as `xa_load`: siblings resolved, retry and zero entries empty), the 6.18 swap table (folio pointers) and the 7.1 one (PFN entries); every hit checked against `folio->swap` and `PG_uptodate` |
| Plugins | `linux.swap.Areas`, `linux.zram.Devices` (2.0.0), `linux.zram.Pages`, `linux.zram.Coverage`, `linux.zram.Slots` (2.0.0, owner columns), `linux.zram.ShmemFiles` (2.0.0), `linux.zram.ShmemPages` (2.0.0), `linux.zram.YaraScan` (offered when yara-python or yara-x imports, as stock `yarascan`). One typed fact per column (a list becomes columns or child rows). Shared helpers are classmethods of the versioned `ZramUtilities` (1.0.0), which every plugin requires |

## Still needs a real image

- Recompression and writeback: no sample uses either, so both are unit-tested only. None of the
  four lab kernels sets `CONFIG_ZRAM_MULTI_COMP`; Fedora's kernel (sample F) does, but no
  recompression algorithm is configured there, and no sample has a backing device. Both are
  compiled in elsewhere too: Fedora's and Arch's kernel configs set `CONFIG_ZRAM_MULTI_COMP=y` and
  `CONFIG_ZRAM_WRITEBACK=y` (Arch also defaults to zstd), and ChromeOS enables recompression (lz4)
  and writeback by default (paper, "Where zram is deployed").
- A page read from the swap cache and checked against guest truth. On the lab images only the
  "not in the swap cache" case occurs. On sample F (the 6.19 swap table) `linux.zram.Slots` finds
  two slots whose only owner is a swap cache folio; their content was not scored against guest
  truth. The 7.1 swap table's PFN entries and a folio caught before `PG_uptodate` are unit-tested
  only.
- Kernels built without `CONFIG_X86_5LEVEL` (46-bit zsmalloc layouts), and 7.3 or later:
  unit-tested only.
- shmem and owner paths no sample hits (each has a unit test): a shmem page in the swap cache,
  SysV and shared anonymous memory with swapped pages, shmem pages on disk swap or written back,
  and a YARA hit inside a shmem file on the probe images (sample D has none). The stock Fedora 44
  sample covers Fedora's `mem_cgroup_ids` (6.19) and YARA hits in staged shmem files
  (`results/fileless_F-fedora44.json`). It also has 21 slots with two owners (the same address in
  two `sshd-session` processes, as `fork` leaves a shared swapped page): `linux.zram.Slots` lists
  both owners of each, but no guest truth was recorded for them, so that path is exercised there
  and not scored.
- An image on which part of a shmem file's page index is lost (smear, or a missing physical
  range). The walker reports an XArray node that is unreadable, freed or in use by another file, and
  keeps the rest of the tree: `linux.zram.ShmemFiles` counts the pages below it as unreadable,
  withholds the SHA-256 and warns, `linux.zram.ShmemPages` prints a row for it, and a slot owned
  only through it comes out `unattributed`. This is unit-tested only: the staged files of the
  samples were all read whole (every page equal to the guest's record), so no sample shows it.
  What still goes unseen is in the paper, section 7.2.
- shmem file contents on 5.15: no probe image of that kernel was taken. Its large folios, stored
  page by page, are unit-tested only.
- `linux.zram.YaraScan` scans each slot as its own page, so a string split across two swapped pages
  is missed (VmaYaraScan finds it; 0 such hits on sample D). Holder PIDs come from fd tables and
  mappings only.
- The shmem plugins were run with release 2.28.2 only, not with `develop`.

## Notes

- Volatility keeps one cache database per user. Two `vol` runs started at the same time can fail
  with `sqlite3.OperationalError: database is locked` (stock Volatility too); give parallel runs
  their own `--cache-path`.
- A configuration saved with `--save-config` while the layer was installed rebuilds the layer on
  `-c`; `--zram-disable` does not undo it there.
- `--parallelism threads` fails on these samples with stock Volatility 2.28.2 as well.
- Stock `linux.lsmod.Lsmod` fails on sample B (7.0) in Volatility 2.28.2 with or without the layer:
  7.0's `struct taint_flag` has no `module` member.

## Reproducing the numbers

`tools/check_claims.py` fails if a number in this README appears nowhere in the files of
`results/` (or in its allow list of definitions); it does not check that the number comes from
the field the sentence names.

All in WSL / Linux, from the repository root, with the venv of "Install" active (`../venv`).
`S` = symbol directory of the sample's kernel (`S/68` for A and D), `T` = directory holding the
truth folders, both as unpacked by `docs/samples.md`; give the images, `S` and `T` with their real
paths (for example `../S` if they sit next to the clone).

Run `check_claims.py` first, on the results as committed. Each command after it rewrites its
result file: the counts come out the same, but times, rates and peak memory are those of your
machine, so `check_claims.py` run again afterwards reports the README's timings as untraced (the
test time of `repo_facts.py`, for one). These need no image: `check_claims.py`, `real_images.py`,
`u1u3_summary.py` and the two commands for sample F (they read `results/` and the truth folders
only), and `repo_facts.py` and `bench_codecs.py` (they measure the tests and the codecs again).
Two commands need more than the download set: `side_effects.py` wants an image without zram of
your own for its `sample1` rows (ours is not shipped), and `time_plugins.sh` fills the "Earlier"
column only when the `plugins` folder of a checkout of commit `c66d276` is its last argument.

```
python3 tools/check_claims.py
python3 tools/check_truth.py A-6.8.elf S T/A-6.8/marker.json --json results/check_truth_A-6.8.json
python3 tools/check_truth.py B-7.0.0-43.elf S T/B-7.0.0-43/marker.json --json results/check_truth_B-7.0.0-43.json
python3 tools/check_truth.py C-6.1.elf S T/C-6.1/marker.json --json results/check_truth_C-6.1.json
python3 tools/check_truth.py J-5.15.elf S T/J-5.15/marker.json --json results/check_truth_J-5.15.json
vol -q -p plugins -s S -f B-7.0.0-43.elf linux.zram.Devices > results/B-7.0.0-43.linux.zram.Devices.txt   # and C, J
python3 tools/real_images.py results/real_images.json --truth T
vol -q -p plugins -s S -f D-6.8.elf linux.zram.Coverage --pid 1436 1462 700 > results/D-6.8.linux.zram.Coverage.txt
python3 tools/before_after.py --vol ../venv/bin/vol --symbols S --scenario D-6.8.elf T/D-6.8 \
    --devices A-6.8.elf A-6.8.elf T/A-6.8 --rule toy_implant.yar --out results/before_after.json
python3 tools/bash_rows.py D-6.8.elf S T/D-6.8 1436 --json results/bash_rows_D.json
python3 tools/side_effects.py --vol ../venv/bin/vol --symbols S --sample D=D-6.8.elf \
    --sample sample1=NON_ZRAM.elf --work WORK --out results/side_effects.json
tools/time_plugins.sh ../venv/bin/vol S D-6.8.elf A-6.8.elf toy_implant.yar results/timings.tsv
# U3 and U1 (CACHE: a Volatility cache directory for these runs; 6.1 and 6.8 as 7.0; B, C and J as A)
python3 tools/check_shmem.py U3-probe-7.0.elf S T/U3-probe-7.0 --cache-path CACHE --json results/check_shmem_U3-probe-7.0.json
python3 tools/check_owners.py A-6.8.elf S --marker T/A-6.8/marker.json --cache-path CACHE --json results/check_owners_A-6.8.json
python3 tools/check_owners.py U3-probe-7.0.elf S --probe T/U3-probe-7.0 --cache-path CACHE --json results/check_owners_U3-probe-7.0.json
python3 tools/check_yara.py D-6.8.elf S toy_implant.yar --cache-path CACHE --json results/check_yara_D-6.8.json
python3 tools/peak_memory.py D-6.8.elf S toy_implant.yar --cache-path CACHE --json results/peak_memory_D-6.8.json
python3 tools/u1u3_summary.py results/u1u3_summary.json
# F: score the stock and plugin outputs recorded in the truth folder (T/F-fedora44/vol), then condense
python3 tools/check_fileless.py T/F-fedora44 T/F-fedora44/vol
python3 tools/fileless_summary.py T/F-fedora44 results/fileless_F-fedora44.json
python3 tools/repo_facts.py results/repo_facts.json
python3 tools/bench_codecs.py --json results/bench_codecs.json
```

Some result files have no command above. `before_after_develop.json` is `before_after.py` run
with a venv that holds `develop`; `perf_review_fixes.json` and `timings_review_fixes.tsv` compare
the code before and after the review fixes on one machine; the `check_truth_*.txt` files are the
printed output of `check_truth.py`, and the two `*.linux.swap.Areas.txt` files that of
`linux.swap.Areas`; `check_truth_A.json` is an earlier run on A, `check_truth_zram-smoke-6.8.*`
a run on an early test image that is not in the sample set, and `u1u3_regression.json` a
regression run (paper, Appendix B).

How old the result files are: `repo_facts.json` is from 2026-12-25, `shmem_dump_first_run.tsv`
from 2026-12-30, `image_checks.txt` and `merlin_M-fedora44.json` from 2026-12-31; all others were written on 2026-12-11, while the code was still under review, and `git log -- results/<file>` names the commit
of each. Sample D's table (`before_after.json`, `bash_rows_D.json`, `side_effects.json`) and
`timings.tsv` date from commit `cdf5053`; 13 commits that touch `plugins/` came in after it that
day, and those files were not written again. Later checks: a rerun of `before_after.py` and
`bash_rows.py` from a fresh clone, one plugin commit before the last of the 13, gave the same counts
(its output was not kept in `results/`); `timings_review_fixes.tsv` (the bash, YARA and pslist
commands on D and the Coverage command on A printed identical output before and after the review
fixes); and `peak_memory_D-6.8.json` (the YARA rule over every process of D: 70 hits stock, 4,006
with the final layer). The sample J files were written after the last of the 13.

Four more commits touch `plugins/` (2026-12-24 and 25): lost parts of a shmem file's page index
(two), large folios on 5.15, very sparse files. They change `ShmemFiles`, `ShmemPages` and the shmem part of the
slot owner index, not the layer. The images were run again after them, at commit `2b07b46`
(`results/image_checks.txt`, each number next to the published one): the Quick start, the probe
files, the slot owners and sample D's table give the published counts, and `ShmemFiles` and
`ShmemPages` print the same as before the four commits on six images (kernels 5.15 to 7.0).

`tools/package_samples.sh` builds the download set for samples A to D and the three U3 probes (xz
images, ISFs, truth archives, `SHA256SUMS`) and writes `results/samples_release.tsv`; F and J were
added to the set by hand afterwards. `tools/render_paper.py` renders `docs/paper.pdf` from
`docs/paper.md`.

## Tests

`python -m pytest` (no image needed): 806 tests, all passing in 15.6 s (`results/repo_facts.json`,
fields `tests_passed` and `tests_seconds`; WSL 2, Python 3.12.3, Volatility 3 2.28.2; on Windows
with Python 3.11 the same 806 pass). They cover the codecs (vectors from real
compressors), swap PTEs, synthetic kernel eras (5.15 to 7.x, flag layouts, table entry layouts, obj
encodings, spanning / huge / same-filled / written-back slots, the 7.0 swap table), the layers, the
automagic, `--save-config` reload and the swap cache (XArray, large folios, retry and zero
entries, a folio not yet `PG_uptodate`, the 7.1 PFN table) on a synthetic kernel
with real page tables, and raw slot and page bytes taken from real 6.8, 7.0 and 6.1 images. For
the shmem and owner code: the XArray walker (value and folio entries, sibling orders, three
levels, corrupt nodes, half-written entries, and the point lookup; 20 tests), a synthetic kernel with tmpfs, memfd, SysV and shared anonymous
files in the three `shmem_inode_info` layouts, every page source, lost parts of a page index, a
large folio as 5.15 stores it and a 2 TiB sparse file (38), and both `swap_cgroup`
layouts, the cgroup id maps, the process owner index and the plugins' requirement on
`ZramUtilities` (8).
`ruff check` and `ruff format --check` are clean under upstream volatility3's settings (line
length 88, its lint set plus import order, bugbear and no prints).

## Why it should win

- **Analysis curve**: a page swapped to zram was lost to Volatility 3 and every plugin hid the
  loss. With this entry the attacker's shell history goes from 0 of 14 commands to all 14, a YARA rule
  from 70 to 4,006 hits, and a payload staged in a memfd from unlisted to rebuilt hash-equal.
- **Core capability, not one more plugin**: every existing and future Linux plugin reads the
  recovered pages, with no framework patch; and the shmem reader and slot owners find evidence
  that is on no disk and in no page table.
- **Checked, not asserted**: every recovery result is scored against ground truth recorded inside
  the guest, and every number here traces to `results/` or to a sample's truth archive. The full
  argument is the last section of
  [`docs/paper.md`](docs/paper.md), "Why this entry should win"; it builds on Richard and Case
  (below).

## Prior work

Golden G. Richard III and Andrew Case, "In lieu of swap: Analyzing compressed RAM in Mac OS X and
Linux", DFRWS 2014, first made compressed memory readable to a memory forensics framework. Their
Volatility 2 work decompressed Mac OS X's WKdm pages and, on Linux, zswap's LZO pages held in zbud
storage (kernel 3.11), and set the goal that every plugin should see compressed pages transparently.
This entry takes that idea and that goal from them. What it adds to their work:

- **zram on zsmalloc**, the design Linux distributions adopted since: the zram slot table (whose flag
  and entry layouts changed several times), zsmalloc objects in three encodings, `zpdesc`, huge and
  same-filled slots, and the 6.18+ swap table. The 2014 paper covers zswap and zbud only.
- **Volatility 3**, which had no Linux swap code at all.
- **Transparent to every existing plugin**: the swapped page is produced inside the kernel layer's
  translation, so `bash`, `psaux`, `envars`, `vmayarascan`, `proc.Maps --dump` and the rest read it
  with no change (the 2014 Linux support reached plugins through a rewritten `linux_dump_maps`).
- **Five kernel versions on real images** (5.15, 6.1, 6.8, 6.19, 7.0), checked page by page against
  hashes recorded in the guest, with the layout read from the ISF and every object verified against
  the kernel's own header tag.
- **Current compressors**: LZO-RLE (the kernel default since 5.1, which general LZO libraries do
  not decode), LZ4 and Zstandard, plus a clean-room pure-Python LZO and LZO-RLE decoder.
- **Memory no page table reaches**: tmpfs, `/dev/shm` and memfd files rebuilt from their swap
  entries (including 7.0's 2 MiB entries), and an index of the zram slots with each one's owner
  and cgroup, so YARA over the whole device reports who held each hit.

Outside Volatility, the crash utility reads zram pages in kernel crash dumps inside its
interactive commands, and OpenLinuxAnalysisKit, a crash extension for Android (arm64) dumps, has
commands that print a range of addresses from zram and from shared memory swapped to zram
(`lp zram`, `lp shmem`; from its documentation, we have not run it). See the paper's "Related
work" for both
and for Windows compressed-memory work in Volatility.

Concurrent work: TmpfsRecover, another entry to this year's contest (public since 2026-12-16; we
know it from its documentation only, read 2026-12-24), is a Volatility 3 plugin that recovers
named tmpfs files and shows where each byte range came from, with zram decoding for a fixed list
of kernel builds. The two overlap on a named tmpfs file whose pages are in zram. This entry
decodes zram in a layer, so process memory and every existing plugin are served as well; it
lists memfds and unlinked files; it names slot owners; and it reads layouts from the image's
symbol file. TmpfsRecover in turn is stricter about holes: it accepts one only when the file's
page counts agree, a check this entry does not make (paper, "Related work").

## AI disclosure

This entry was developed with Claude Code (Anthropic) as a coding and writing assistant. It helped
draft code, tests and this text, read kernel source across versions, and build the sample
pipeline. The author reviewed the code and the text and is responsible for them. Every
result is measured from the shipped samples against ground truth recorded inside the guest (one
exception: the side-effect check on an image without zram, which is not in the download set); no
output, sample or number was generated by a model.

## Licence

Volatility Software License 1.0 (`LICENSE.txt`), the framework's own licence. No GPL code is
included: python-lzo and the kernel's LZO compressor are used only to generate test vectors.
Sample M analyses a real third-party red-team tool, the **unmodified** Merlin agent
(`Ne0nd0g/merlin-agent`, GPLv3), which is publicly available upstream. It is not part of this
repository's own code. Recovering it is the point of the exhibit, so sample M's memory image
necessarily contains the agent's pages; publishing that image therefore redistributes the unmodified
GPLv3 work. It is provided with attribution and a pointer to the public upstream source
(release v2.6.0, https://github.com/Ne0nd0g/merlin-agent/tree/v2.6.0) as GPLv3 requires, is not modified, and is not shipped as a
standalone binary. The licence text and the source pointer are in the release, next to the
sample (`M-fedora44.LICENSE-GPLv3.txt`, `M-fedora44.NOTICE.txt`).
