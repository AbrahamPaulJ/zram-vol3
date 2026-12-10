#!/bin/bash
# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
# Runs the fileless-staging checks of sample F: stock Volatility 3 (no zram plugins) and the zram
# plugins on the same image, every output as JSON in OUT_DIR, then tools/check_fileless.py scores
# them against the truth folder (OUT_DIR/analysis.json) and tools/fileless_summary.py condenses that.
#
# Usage: tools/check_fileless.sh VOL SYMBOL_DIR IMAGE TRUTH_DIR RULE OUT_DIR [SUMMARY.json]
#   e.g. tools/check_fileless.sh venv/bin/vol S/619 F-fedora44.elf T/F-fedora44 fileless_toy.yar \
#        WORK results/fileless_F-fedora44.json
# The PIDs come from TRUTH_DIR/pids_fileless.txt. OUT_DIR/cache is a private Volatility cache.
set -uo pipefail
if [ $# -lt 6 ]; then sed -n 9,12p "$0"; exit 2; fi
VOL=$1; SYMS=$2; IMG=$3; TR=$4; RULES=$5; O=$6; SUMMARY=${7:-}
HERE=$(cd "$(dirname "$0")" && pwd)
PLUGINS=$HERE/../plugins
CACHE=$O/cache
mkdir -p "$O" "$CACHE"   # vol fails on a --cache-path that does not exist
A=$(sed -n 's/.*fl_a=\([0-9]*\).*/\1/p' "$TR/pids_fileless.txt")
B=$(sed -n 's/.*fl_b=\([0-9]*\).*/\1/p' "$TR/pids_fileless.txt")
echo "image $IMG, payload_a PID $A, payload_b PID $B" | tee "$O/timings.txt"

run() { # NAME stock|ours [-o DIR] vol-args...
  local name=$1 kind=$2; shift 2
  local pre=(-q -r json --cache-path "$CACHE" -s "$SYMS" -f "$IMG")
  [ "$kind" = ours ] && pre+=(-p "$PLUGINS")
  if [ "${1:-}" = -o ]; then rm -rf "$2"; mkdir -p "$2"; pre+=(-o "$2"); shift 2; fi
  local t0 rc
  t0=$(date +%s)
  "$VOL" "${pre[@]}" "$@" > "$O/$name.json" 2> "$O/$name.err"; rc=$?
  printf '%-16s %-5s rc=%d %4d s  %s\n' "$name" "$kind" "$rc" $(($(date +%s) - t0)) "$*" | tee -a "$O/timings.txt"
}

run s_pslist       stock linux.pslist.PsList
run s_maps         stock linux.proc.Maps --pid "$A" "$B"
run s_files        stock linux.pagecache.Files
run s_blob_inode   stock -o "$O/out_s_blob" linux.pagecache.InodePages --find /tmp/zfl-stage/config.bin --dump
run s_vmayara      stock linux.vmayarascan.VmaYaraScan --pid "$A" "$B" --yara-file "$RULES"
run s_maps_dump    stock -o "$O/out_s_maps" linux.proc.Maps --pid "$A" "$B" --dump
run o_shmemfiles   ours  -o "$O/out_o_all" linux.zram.ShmemFiles --dump
run o_shmemfiles_a ours  -o "$O/out_o_a" linux.zram.ShmemFiles --pid "$A" --dump
run o_shmemfiles_b ours  -o "$O/out_o_b" linux.zram.ShmemFiles --pid "$B" --dump
run o_shmempages   ours  linux.zram.ShmemPages
run o_yarascan     ours  linux.zram.YaraScan --yara-file "$RULES"
run o_slots        ours  linux.zram.Slots
run o_vmayara      ours  linux.vmayarascan.VmaYaraScan --pid "$A" "$B" --yara-file "$RULES"
run o_devices      ours  linux.zram.Devices
run o_areas        ours  linux.swap.Areas

PY=python3; command -v "$PY" > /dev/null || PY=python
"$PY" "$HERE/check_fileless.py" "$TR" "$O" || exit 1
if [ -n "$SUMMARY" ]; then
  "$PY" "$HERE/fileless_summary.py" "$TR" "$SUMMARY" "$O/analysis.json" || exit 1
fi
