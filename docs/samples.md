# Memory samples

Download: the GitHub release [`samples-2026-12`](https://github.com/AbrahamPaulJ/zram-vol3/releases/tag/samples-2026-12); each file is at
`https://github.com/AbrahamPaulJ/zram-vol3/releases/download/samples-2026-12/<file>`.

Ten memory images of a throwaway QEMU/KVM guest (2 GiB RAM, 2 vCPUs, 4-level paging): samples A to
D and J (5.15) for the translation layer, three U3 probe images (6.1, 6.8, 7.0) for the shmem plugins and slot
owners, sample F, a stock Fedora 44 image with a fileless-staging scenario, and sample M, the same stock Fedora 44
with a real, unmodified public red-team agent (the Merlin agent) run fileless from a memfd. Each is an ELF
core written by QMP `dump-guest-memory` with the guest paused, so the image is consistent (no
smear). Each comes with the symbol file (ISF) of its kernel, which includes the zram module's
types, and the ground truth recorded inside the guest. The guest is a disposable VM made for these
samples: its user, password and SSH key exist only there, and no data from the host machine is in
the images.

## Files

| File | What | Bytes |
|---|---|---|
| `A-6.8.elf.xz` | sample A, xz-compressed | 117,434,660 |
| `B-7.0.0-43.elf.xz` | sample B | 762,541,736 |
| `C-6.1.elf.xz` | sample C | 158,547,828 |
| `D-6.8.elf.xz` | sample D | 306,062,764 |
| `U3-probe-6.1.elf.xz`, `U3-probe-6.8.elf.xz`, `U3-probe-7.0.elf.xz` | U3 probe images | 74,612,572 / 109,039,236 / 141,756,144 |
| `F-fedora44.elf.xz` | sample F (stock Fedora 44, 6.19.10-300.fc44.x86_64) | 122,768,844 |
| `M-fedora44.elf.xz` | sample M (stock Fedora 44, 6.19.10-300.fc44.x86_64, real agent run fileless) | 98,349,396 |
| `J-5.15.elf.xz` | sample J (Ubuntu 22.04, 5.15.0-203-generic) | 180,820,364 |
| `6.8.0-147-generic.json.xz` | ISF for A, D and the 6.8 probe (vmlinux plus zram.ko types) | 3,334,976 |
| `7.0.0-43-generic.json.xz` | ISF for B and the 7.0 probe | 3,839,060 |
| `6.1.0-58-cloud-amd64.json.xz` | ISF for C and the 6.1 probe | 1,803,384 |
| `6.19.10-300.fc44.x86_64.json.xz` | ISF for F and M (same Fedora 44 kernel) | 3,641,744 |
| `5.15.0-203-generic.json.xz` | ISF for J | 2,440,284 |
| `A-6.8.truth.tar.xz`, `B-7.0.0-43.truth.tar.xz`, `C-6.1.truth.tar.xz` | ground-truth folder of each lab sample | 684,592 / 682,940 / 668,720 |
| `D-6.8.truth.tar.xz` | ground-truth folder of sample D | 3,413,120 |
| `F-fedora44.truth.tar.xz` | ground-truth folder of sample F (502 files, 70,658,245 bytes unpacked) | 11,568,920 |
| `M-fedora44.truth.tar.xz` | ground-truth folder of sample M (`state.json`, `validate.json`, the plugin and stock `vol/` text output; the large stock VMA dumps and the rebuilt binary are left out) | 820,360 |
| `J-5.15.truth.tar.xz` | ground-truth folder of sample J, with the checks' `vol/` output | 687,720 |
| `U3-probe-6.1.truth.tar.xz`, `U3-probe-6.8.truth.tar.xz`, `U3-probe-7.0.truth.tar.xz` | ground-truth folder of each probe | 115,736 / 115,528 / 124,796 |
| `toy_implant.yar` | the YARA rule used on sample D | 326 |
| `fileless_toy.yar` | the YARA rule used on sample F | 1,397 |
| `SHA256SUMS` | SHA-256 of every file above | |
| `M-fedora44.LICENSE-GPLv3.txt`, `M-fedora44.NOTICE.txt` | the licence of the Merlin agent inside sample M, and its attribution and source pointer; not in `SHA256SUMS` | |
| `SAMPLES.md`, `manifest.tsv`, `pack.log` | a copy of this page as of the upload (where the two differ, this page is the current one), the file list and the packing log; not in `SHA256SUMS` | |

Total: the A-to-F set is 2,006,709,565 bytes with `SHA256SUMS` (`results/samples_release.tsv`); sample M adds
99,169,756 (its image 98,349,396 plus its truth archive 820,360), for 2,105,879,321 bytes in all
(`results/merlin_M-fedora44.json`). Sample B compresses
least (the cause was not investigated; the image content is what the guest held). Each `.elf.xz` was checked after
compression by decompressing it and comparing the SHA-256 of the result with the hash recorded at
dump time (below); F and D were checked that way again from the hosted files on 2026-12-24.
`tools/package_samples.sh` built the set for A to D and the three probes; F and J were added by
hand afterwards.

```
sha256sum -c SHA256SUMS
xz -dk A-6.8.elf.xz                     # 2,164,459,643 bytes; about 2 GiB per image once decompressed
mkdir -p S/68 S/70 S/61 S/619 S/515 T
cp 6.8.0-147-generic.json.xz S/68/; cp 7.0.0-43-generic.json.xz S/70/; cp 6.1.0-58-cloud-amd64.json.xz S/61/
cp 6.19.10-300.fc44.x86_64.json.xz S/619/; cp 5.15.0-203-generic.json.xz S/515/
for f in *.truth.tar.xz; do tar -C T -xJf "$f"; done
```

`F-fedora44.truth.tar.xz` holds two links (`vol/u3dir/truth.json` and `vol/u3dir/probe.json`)
that point at paths on the machine that built it. Linux `tar` unpacks them as dangling links;
Windows `tar` reports two errors and a failure status. All 502 files are extracted either way,
and nothing reads the two links.

One directory per kernel (the `tools/` commands in the README were run that way, for example
`S/68` for A and D); `vol -s S` also works with all five below it, because Volatility picks the
ISF whose banner matches the image.

| Image | Bytes | SHA-256 (decompressed) |
|---|---|---|
| `A-6.8.elf` | 2,164,459,643 | `884503350cc40b2cc9f7f5abf50dac88d03a3b73b9bf5239acf2692d5e97d875` |
| `B-7.0.0-43.elf` | 2,164,459,643 | `d3ce568125f75a02ba148e64e2943f8fc33bb540882843dc6c1ada0d5a3672c8` |
| `C-6.1.elf` | 2,164,394,051 | `256beec2f22394618312ca9df33d1921a81484b915014dd2c0f119980b8cce14` |
| `D-6.8.elf` | 2,164,459,643 | `ec6f439ba83c345febd7ac64c10dcf0ecbf2dc9cd28b95f9231620be18fbb017` |
| `U3-probe-6.1.elf` | 2,164,394,051 | `56acca707c62452942fc515c9e49b7a39b8da73dc40d90ea6b9091d92181a5c1` |
| `U3-probe-6.8.elf` | 2,164,459,643 | `23578a2cf514cb12439b1d0893ce64c9f309233378990648119067b38ddb850b` |
| `U3-probe-7.0.elf` | 2,164,459,643 | `9f471b5cdada3e732a231a267fa726b4ab82f882877d0b4c91d862e758fd2239` |
| `F-fedora44.elf` | 2,164,459,643 | `b244d283e203d4799153f8814fcc3d7f551f9bbe0e34632b4557d7564de5f2b7` |
| `M-fedora44.elf` | 2,164,459,643 | `5bd2974b1bf90297e4b5a38813f3bd0d834a851b785fc53427ac0cc7cc57a842` |
| `J-5.15.elf` | 2,164,459,643 | `920b4f776eb571c17064fe5686f88c3029ea69f18ae7e10d3e1ad85cf7631401` |

## Lab samples A, B, C, J: what they prove

Same recipe on four kernels: three zram swap devices at equal priority (zram0 lzo-rle, zram1 lz4,
zram2 zstd, 1 GB each), disk swap off, `vm.swappiness=200`; a marker process in its own systemd
service (`zmarker.service`) maps 16,384 pages and fills page `i` by kind `i mod 4` (text, random, one repeated 8-byte
word, half zero), recording the SHA-256 of each page at fill time; cgroup `memory.reclaim` pushes
about three quarters of it into zram (5.15 has no `memory.reclaim`, so on J the service's
`memory.high` is lowered and restored instead); `/proc/PID/pagemap` is read right before the dump and again
after it (no entry changed).

| Sample | Kernel | Marker PID | What it exercises |
|---|---|---|---|
| A | Ubuntu 24.04, 6.8.0-147-generic | 1396 | zsmalloc obj encoding V1, `comp_algs`, `swapper_spaces` swap cache |
| B | Ubuntu 24.04 HWE, 7.0.0-43-generic | 1411 | encoding V2, `zpdesc`, the `handle` plus `attr` slot entry, swap table (6.18+), unsized `swap_info`, `atomic64_t` counters |
| C | Debian 12, 6.1.0-58-cloud-amd64 | 633 | `char compressor[]`, encoding V1, zsmalloc built as a module, unsized `swap_info` |
| J | Ubuntu 22.04 (stock cloud image, GA kernel), 5.15.0-203-generic | 1297 | the 5.15 slot layout, encoding V1, zsmalloc built into vmlinux, a kernel without `memory.reclaim` |

Check one with:

```
python3 tools/check_truth.py B-7.0.0-43.elf S/70 T/B-7.0.0-43/marker.json --json out.json
```

Expected output (sample B; the timings vary):

```
all pages: 16384/16384 verified
zram slot state per kind: {('text', 'compressed'): 3072, ('random', 'huge'): 3071, ('same', 'same-filled'): 3071, ('halfz', 'compressed'): 3071}
zsmalloc obj encodings matched: {'V2': 9214}
swapped pages found in the swap cache, per kind: {}
swapped pages on type 0 (lzo-rle): 4187/4187 verified
swapped pages on type 1 (lz4): 4155/4155 verified
swapped pages on type 2 (zstd): 3943/3943 verified
```

| Sample | All pages | Swapped, per device (lzo-rle / lz4 / zstd) | Encodings | Full output |
|---|---|---|---|---|
| A | 16384/16384 verified | 4137/4137, 4049/4049, 4074/4074 | `{'V1': 9195}` | `results/check_truth_A-6.8.txt` |
| B | 16384/16384 verified | 4187/4187, 4155/4155, 3943/3943 | `{'V2': 9214}` | `results/check_truth_B-7.0.0-43.txt` |
| C | 16384/16384 verified | 4096/4096, 4608/4608, 4096/4096 | `{'V1': 9600}` | `results/check_truth_C-6.1.txt` |
| J | 16384/16384 verified | 4032/4032, 4074/4074, 3997/3997 | `{'V1': 9077}` | `results/check_truth_J-5.15.txt` |

`linux.zram.Devices` on each should equal the `mm_stat` lines in the sample's
`zram_state_predump.txt` (pages stored = first field / 4096, compressed bytes = second field,
pool pages = third field / 4096, same-filled = sixth, huge = eighth).

The truth folder of a lab sample holds `marker.json` (per page: address, kind, fill-time SHA-256,
raw pagemap entry, swap type and offset), `marker.after.json` (re-read after the dump),
`marker_summary.txt`, `zram_setup.txt` and `zram_state_predump.txt` (`/proc/swaps`, `zramctl`,
`comp_algorithm`, `mm_stat` and kernel config lines), `reclaim.txt`, `recompress.txt` (why
recompression could not be exercised: `CONFIG_ZRAM_MULTI_COMP` is off), `dump_truth/` (process list,
modules, kernel) and `sha256.txt`.

## Scenario sample D: what it proves

An image made to resemble an incident rather than a test, on Ubuntu 24.04 (6.8.0-147-generic) with
the Ubuntu package's own `systemd-zram-generator` configuration (one device, lzo-rle, 983.5 MiB,
`vm.swappiness` left at its default):

- redis-server (PID 700) holding a planted fake credential (`svc:billing:db_password`);
- an SSH login whose interactive bash (PID 1436) received 14 attacker-style commands, starting with
  `unset HISTFILE`, with `~/.bash_history` deleted first, so the heap is the only record;
- a benign stand-in implant (`python3 ./updater.py`, PID 1462) that builds a fake C2 URL and key at
  run time and keeps them in its heap;
- then idle time and two `stress-ng --vm` bursts, which pushed the idle processes' pages into zram.

Expected results (`results/before_after.json`, `results/D-6.8.linux.zram.Coverage.txt`):

| Command | Stock (`--zram-disable`) | With the layer |
|---|---|---|
| `linux.bash.Bash --pid 1436` | 0 history rows | 15 rows: the 14 typed commands and 1 row of real heap data (`part))`) |
| `linux.vmayarascan.VmaYaraScan --pid 1462 --yara-file toy_implant.yar` | 70 hits | 4,006 hits |
| `linux.zram.Coverage --pid 1436 1462 700` | | swapped 427 / 1,305 / 329, recovered 100.0% of each |

The truth folder holds the typed commands (`commands_typed.txt`), the session log, the PIDs,
per-process pagemap before and after the dump (`procs.json`, `procs.after.json`), where the planted
strings were found in `/proc/PID/mem` after the dump (`strings_found.json`), the stress log, the zram
state before the dump, and `baseline/`, the stock Volatility output recorded when the sample was
made.

## U3 probe images: what they prove

One image per kernel (Debian 12 6.1.0-58-cloud-amd64, Ubuntu 24.04 6.8.0-147-generic, Ubuntu 24.04 HWE
7.0.0-43-generic), each with one 1 GB lzo-rle zram swap device. A probe process in its own systemd unit
(`u3probe.service`) creates shmem objects with known content (every 4 KiB page starts with a header
naming the run, object and index; SHA-256 of each page recorded at fill time), then the unit's cgroup
is pushed into zram with `memory.reclaim`:

| Object | Path in the image | Kind | Pages | Held by |
|---|---|---|---|---|
| `memfd` | `/memfd:u3probe-memfd` | memfd, mapped | 512 | the probe (fd and mapping) |
| `elf` | `/memfd:u3probe-elf` | memfd holding a copy of `/usr/bin/ls` | 37 / 35 / 35 | the probe |
| `shm` | `/dev/shm/u3probe-shm.bin` | tmpfs file | 256 | nobody (closed) |
| `tmpfs` | `/mnt/u3tmp/u3probe-tmpfs.bin` | file on a fresh tmpfs mount | 256 | nobody |
| `memfd_thp` | `/memfd:u3probe-memfd-thp` | memfd, written with `shmem_enabled=always` | 1,024 | the probe (fd) |
| `huge` | `/mnt/u3huge/u3probe-huge.bin` | file on a `huge=always` tmpfs | 1,024 | nobody |
| `memfd_64k` (7.0 only) | `/memfd:u3probe-memfd-64k` | memfd, written with the 64 kB mTHP setting | 256 | the probe (fd) |

Probe PIDs: 613 (6.1), 1587 (6.8), 1559 (7.0). Check one with (CACHE: a Volatility cache directory):

```
python3 tools/check_shmem.py U3-probe-7.0.elf S/70 T/U3-probe-7.0 --cache-path CACHE --json out.json
python3 tools/check_owners.py U3-probe-7.0.elf S/70 --probe T/U3-probe-7.0 --cache-path CACHE --json owners.json
```

Expected results (`results/check_shmem_U3-probe-*.json`, `results/check_owners_U3-probe-*.json`):

| Probe | Files found | Pages = fill-time SHA-256 | Swapped (in zram) = SHA-256 | Swapped pages with the right owner | Stock `pagecache`: memfds listed, swapped pages recovered |
|---|---|---|---|---|---|
| 6.1 | 6 of 6 | 3,109 / 3,109 | 2,048 / 2,048 | 2,048 / 2,048 | 0 of 3, 0 |
| 6.8 | 6 of 6 | 3,107 / 3,107 | 2,560 / 2,560 | 2,560 / 2,560 | 0 of 3, 0 |
| 7.0 | 7 of 7 | 3,363 / 3,363 | 3,363 / 3,363 | 3,363 / 3,363 | 0 of 4, 0 |

On 6.1 and 6.8 the two memfds the probe maps are resident and everything else is in zram (on 6.1
`huge` is half resident, as one 2 MiB folio); on 7.0 every page is in zram, and `memfd_thp` and `huge`
were swapped as whole 2 MiB folios (order-9 swap entries). Every swapped probe page is charged to
`/system.slice/u3probe.service`.

The truth folder of a probe holds `probe.json` (objects, sizes and the fill-time SHA-256 of every
page), `truth.json` and `truth.after.json` (`mincore` per page, the probe's pagemap and smaps, read
before and after the dump), `truth_before.json` (before reclaim), `summary*.txt`, `consistency.txt`
(no entry changed across the dump), `thp_settings.txt`, `reclaim.txt`, `zram_setup.txt`,
`timings.txt`, `dump_truth/` (process list, modules, kernel), the output of the throwaway check
plugin used before the entry's plugins existed (`u3check.txt`) and `sha256.txt`.

## Scenario sample F: what it proves

**Sample F: stock Fedora 44, kernel 6.19.10-300.fc44.x86_64, 2 GB guest, zram exactly as Fedora ships it.** F shows the
plugins work on an unmodified distro default (`zram-generator-defaults`: `zram0`, 1.9 GiB disksize, `lzo-rle`,
swappiness 60, SELinux enforcing, systemd-oomd on), and on a fileless-staging scenario in the PUMAKIT / BPFDoor
pattern: a benign static ELF run from a memfd (`/memfd:zfl-tgt (deleted)`, no fd held), a second one run from
`/dev/shm/zfl-b` and unlinked, and a 512 KiB config blob left on tmpfs, plus two 768-page heap buffers carrying a fake
C2 URL and key. The pages were pushed out in two steps: an idle minute and two `stress-ng` runs, then a top-up
`memory.reclaim` write on the stager's unit for what was still resident (`stress.txt`, `fileless/reclaim.txt` and
`timings.txt` in the truth folder). After that every staged page (181 + 181 + 128 file pages, 768 + 768 buffer
pages) is in zram: 34,649 slots in use in the image, 0 unattributed (2 known only from the swap cache, 1 swap
header). Expected outputs (`results/fileless_F-fedora44.json`):

- Stock Volatility 3 sees the processes (`pslist`: 2483 `memfd:zfl-tgt`, 2513 `zfl-b`) and names the mappings, but
  recovers nothing: `proc.Maps --dump` 0 of the 181 pages of either ELF and 0 of 768 buffer pages equal the fill-time content,
  `VmaYaraScan` 0 hits, `pagecache.Files` does not list the memfd at all, lists the unlinked `/dev/shm/zfl-b` and the
  blob with 0 cached pages, and `InodePages --find` on the blob returns a 0-byte file.
- With the plugins: `linux.zram.ShmemFiles --dump` lists the memfd (Unlinked, Size 739,256, Holder PID 2483), the
  deleted shm ELF (Holder 2513) and the blob (no holder) and writes all three with sha256 equal to the staged files
  (`66f3ca5e...`, `223283c2...`, `9cbc8826...`), 181 / 181 / 128 pages each equal to fill time. `ShmemPages` shows
  Source zram on exactly those pages. `linux.zram.YaraScan` with `fileless_toy.yar` finds `$c2` 768 and `$key` 769 per
  payload (equal to truth), each with owner PID and exact VA, 3 hits on file page 139 of each ELF (`$c2`, `$key`,
  `$banner`) owned by the shmem file, and in the blob `$magic` on all 128 pages and `$c2` and `$key` on the 16 pages
  0, 8, ..., 120. Every staged slot has an
  owner and the cgroup `/system.slice/zfl-stager.service`. Truth for all of it is in `F-fedora44.truth.tar.xz`
  (`fileless/state.json`, `truth.json`, `verify.json`, `vol/analysis.json`).
- SHA-256 of the raw image: `b244d283e203d4799153f8814fcc3d7f551f9bbe0e34632b4557d7564de5f2b7`. Uses the ISF
  `6.19.10-300.fc44.x86_64.json.xz` and the rule `fileless_toy.yar`. Not covered here: recompression (all slot
  priority bits are 0 on F).

## Scenario sample M: a real red-team agent recovered from zram

**Sample M: the same stock Fedora 44 (kernel 6.19.10-300.fc44.x86_64, zram exactly as Fedora ships it), but the
fileless payload is a real, unmodified, publicly released red-team tool rather than a benign stand-in.** It answers
the one fair criticism of sample F: that its payloads are benign look-alikes. The staged binary is the **Merlin
agent** (`Ne0nd0g/merlin-agent`, `merlinAgent-Linux-x64`, GPLv3, 12,673,148 bytes, SHA-256
`cee7b2eaded9c42db56c59049c1e2c8404460cf74dcdb0bf5f1ee5d1f929ec48`), a documented post-exploitation implant.

The agent is run **fileless**: `memfd_create` -> write the agent's bytes -> `execveat(fd, AT_EMPTY_PATH)` in a
child, which then runs as `/memfd:mrl-tgt (deleted)` with no file on disk. The child's `/proc/PID/exe`, re-read,
hashes equal to the staged bytes, so the running process is the real agent. A forced cgroup `memory.reclaim` pushes
its pages to `/dev/zram0`. The agent beacons to a dead local address with a long sleep; the guest has no route out;
the agent was run only inside the throwaway offline VM. It is the unmodified Merlin agent (GPLv3), publicly
available upstream (release v2.6.0, https://github.com/Ne0nd0g/merlin-agent/tree/v2.6.0); because recovering it is the point, this memory image
necessarily contains its pages, so publishing the image redistributes the unmodified GPLv3 work, with attribution
and that source pointer, never as a standalone binary. Every number below is from `results/merlin_M-fedora44.json`
(truth in
`M-fedora44.truth.tar.xz`: `state.json`, `validate.json`).

| Command | Result |
|---|---|
| Stock `linux.pagecache.Files` | does NOT list the agent's memfd (it lives on the kernel's internal `shm_mnt`) |
| Stock `linux.proc.Maps --pid 1413 --dump` | writes the mapping but does NOT reproduce the agent (its swapped pages are compressed in zram) |
| `linux.zram.ShmemFiles --dump` | lists the memfd (Inode 58, Kind memfd, Path `/memfd:mrl-tgt`, Unlinked, Size 12,673,148, Pages 3095, Swapped 3095, Recovered 3073, Unreadable 22, Holder PID 1413) and writes `shmem.*.memfd_mrl-tgt.dmp` |
| rebuilt file SHA-256 | **`cee7b2eaded9c42db56c59049c1e2c8404460cf74dcdb0bf5f1ee5d1f929ec48`, equal to the real Merlin binary** |
| `linux.zram.ShmemPages` | Source `zram` on 3073 pages (equal to Recovered) |

Of the agent's 3095 file pages, 3073 were recovered directly from compressed zram. The remaining 22 are exactly the
binary's 22 all-zero pages; their zram slots were left unbacked when the forced reclaim returned `-EAGAIN`. The
plugin FLAGS those 22 pages as unreadable rather than inventing content, so its per-file `SHA-256` column is
withheld (printed as the unreadable marker); but because the unreadable pages' true content is zero and the plugin
writes them as zeros, the dumped file is byte-exact and its SHA-256 equals the real binary. A re-run on 2026-12-31
reproduced this exactly, so the 22-unbacked-zero-pages result is deterministic, not an artefact. This is stronger
than sample F's benign payloads: a documented, publicly released implant, recovered byte-exact from compressed
swap, that stock Volatility 3 can neither list nor reconstruct. The scripts that built the guest are not part
of this repository. AI disclosure and the GPLv3 third-party tool are noted in the
README.
