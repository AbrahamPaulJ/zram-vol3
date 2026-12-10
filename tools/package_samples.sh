#!/bin/bash
# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
# Builds the download set for samples A, B, C, D and the three U3 probe images (shmem, tmpfs and
# memfd pages in zram on 6.1, 6.8 and 7.0): each ELF core xz-compressed (and checked by
# decompressing it and comparing the SHA-256 with the one recorded at dump time), its ISF, its
# ground-truth folder as .tar.xz, the YARA rule of sample D and a SHA256SUMS file. Resumable: a
# finished file is renamed from .part, and finished files are skipped on the next run.
#
# Usage (WSL or Linux): tools/package_samples.sh VM_DIR RULE OUT_DIR [results/samples_release.tsv]
#   VM_DIR holds samples/<name>.elf, truth/<name>/ (with sha256.txt) and the ISF folders below.
#   Stops before compressing if less than MIN_FREE_MB (default 3500) MiB are free on /mnt/c
#   (WSL's disk image lives there).
set -u
V=${1:?VM_DIR}
RULE=${2:?RULE}
R=${3:?OUT_DIR}
TSV=${4:-}
MIN_FREE_MB=${MIN_FREE_MB:-3500}
mkdir -p "$R"
LOG=$R/pack.log
M=$R/manifest.tsv
[ -f "$M" ] || printf 'file\tbytes\tseconds\tsource_bytes\n' > "$M"

guard() {
  [ -d /mnt/c ] || return 0
  local free
  free=$(df --output=avail -B1M /mnt/c | tail -1 | tr -d ' ')
  echo "$(date +%T) C: free ${free} MiB" >> "$LOG"
  if [ "$free" -lt "$MIN_FREE_MB" ]; then
    echo "STOP: C: free ${free} MiB below $MIN_FREE_MB" | tee -a "$LOG"
    exit 3
  fi
}

declare -A ISF=(
  [A-6.8]=symbols/6.8.0-147-generic.json.xz
  [D-6.8]=symbols/6.8.0-147-generic.json.xz
  [B-7.0.0-43]=symbols-hwe/7.0.0-43-generic.json.xz
  [C-6.1]=symbols-deb12/6.1.0-58-cloud-amd64.json.xz
  [U3-probe-6.1]=symbols-deb12/6.1.0-58-cloud-amd64.json.xz
  [U3-probe-6.8]=symbols/6.8.0-147-generic.json.xz
  [U3-probe-7.0]=symbols-hwe/7.0.0-43-generic.json.xz
)

for s in A-6.8 B-7.0.0-43 C-6.1 D-6.8 U3-probe-6.1 U3-probe-6.8 U3-probe-7.0; do
  src=$V/samples/$s.elf
  out=$R/$s.elf.xz
  if [ ! -f "$out" ]; then
    guard
    echo "$(date +%T) xz $s" >> "$LOG"
    t0=$(date +%s)
    xz -T2 -6 -c "$src" > "$out.part" || { echo "xz failed $s" >> "$LOG"; exit 2; }
    t1=$(date +%s)
    want=$(awk '{print $1}' "$V/truth/$s/sha256.txt")
    got=$(xz -dc "$out.part" | sha256sum | awk '{print $1}')
    if [ "$want" != "$got" ]; then echo "HASH MISMATCH $s $got" >> "$LOG"; exit 4; fi
    mv "$out.part" "$out"
    printf '%s\t%s\t%s\t%s\n' "$(basename "$out")" "$(stat -c %s "$out")" "$((t1 - t0))" "$(stat -c %s "$src")" >> "$M"
    echo "$(date +%T) done $s $(stat -c %s "$out") bytes in $((t1 - t0)) s, roundtrip sha256 ok" >> "$LOG"
  fi
  tar_out=$R/$s.truth.tar.xz
  if [ ! -f "$tar_out" ]; then
    tar -C "$V/truth" -cJf "$tar_out.part" "$s" && mv "$tar_out.part" "$tar_out"
    printf '%s\t%s\t\t%s\n' "$(basename "$tar_out")" "$(stat -c %s "$tar_out")" "$(du -sb "$V/truth/$s" | cut -f1)" >> "$M"
  fi
  isf=$V/${ISF[$s]}
  isf_out=$R/$(basename "$isf")
  if [ ! -f "$isf_out" ]; then
    cp "$isf" "$isf_out"
    printf '%s\t%s\t\t\n' "$(basename "$isf_out")" "$(stat -c %s "$isf_out")" >> "$M"
  fi
done

rule_out=$R/$(basename "$RULE")
if [ ! -f "$rule_out" ]; then
  cp "$RULE" "$rule_out"
  printf '%s\t%s\t\t\n' "$(basename "$rule_out")" "$(stat -c %s "$rule_out")" >> "$M"
fi

(cd "$R" && sha256sum -- *.xz "$(basename "$RULE")" > SHA256SUMS)
total=$(cd "$R" && du -cb -- *.xz "$(basename "$RULE")" SHA256SUMS | tail -1 | cut -f1)
echo "$(date +%T) ALL DONE, $total bytes" >> "$LOG"
if [ -n "$TSV" ]; then
  { cat "$M"; printf 'total\t%s\t\t\n' "$total"; } > "$TSV"
fi
