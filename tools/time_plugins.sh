#!/bin/bash
# Interleaved wall-clock timings of stock plugins: stock (--zram-disable) and with the layer, and
# optionally with a second (older) copy of the plugin directory, so a speed change is measured in
# the same conditions. Every variant's output is kept and compared.
#
# Usage: tools/time_plugins.sh VOL SYMBOLS SAMPLE_D SAMPLE_A RULE OUT.tsv [OLD_PLUGIN_DIR]
# Sample D: bash PID 1436, implant PID 1462. Sample A: marker PID 1396. Two repetitions each.
set -u
VOL=$1; SYMBOLS=$2; D=$3; A=$4; RULE=$5; OUT=$6; OLD=${7:-}
NEW=$(cd "$(dirname "$0")/../plugins" && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
CACHE=$WORK/cache   # private cache: concurrent runs sharing one fail with "database is locked"
mkdir -p "$CACHE"   # vol fails on a --cache-path that does not exist
variants="stock new"; [ -n "$OLD" ] && variants="stock old new"
printf "plugin\tvariant\tseconds\treturncode\n" > "$OUT"
t() { # label variant args...
  local label=$1 variant=$2; shift 2
  local p=$NEW extra=""
  [ "$variant" = old ] && p=$OLD
  [ "$variant" = stock ] && extra="--zram-disable"
  local t0 t1 rc
  t0=$(date +%s.%N)
  "$VOL" -q --cache-path "$CACHE" -s "$SYMBOLS" -p "$p" $extra "$@" > "$WORK/$label.$variant.out" 2> "$WORK/$label.$variant.err"
  rc=$?
  t1=$(date +%s.%N)
  printf "%s\t%s\t%.1f\t%d\n" "$label" "$variant" "$(echo "$t1 - $t0" | bc)" "$rc" | tee -a "$OUT"
}
"$VOL" -q --cache-path "$CACHE" -s "$SYMBOLS" -p "$NEW" -f "$D" linux.pslist.PsList > /dev/null 2>&1  # warm-up
for rep in 1 2; do
  for v in $variants; do t D_bash "$v" -f "$D" linux.bash.Bash --pid 1436; done
  for v in $variants; do t D_vmayarascan "$v" -f "$D" linux.vmayarascan.VmaYaraScan --pid 1462 --yara-file "$RULE"; done
  for v in $variants; do t D_pslist "$v" -f "$D" linux.pslist.PsList; done
  for v in ${variants#stock }; do t A_zram_coverage "$v" -f "$A" linux.zram.Coverage --pid 1396; done
done
if [ -n "$OLD" ]; then
  for l in D_bash D_vmayarascan D_pslist A_zram_coverage; do
    if cmp -s "$WORK/$l.old.out" "$WORK/$l.new.out"; then echo "# $l: old and new output identical" | tee -a "$OUT"
    else echo "# $l: OUTPUT DIFFERS between old and new" | tee -a "$OUT"; fi
  done
fi
