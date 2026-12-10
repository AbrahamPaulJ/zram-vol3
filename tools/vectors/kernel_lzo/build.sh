#!/bin/sh
# Builds the kernel LZO compressor as a userspace vector generator (run inside Linux / WSL).
# Usage: build.sh OUTDIR [KERNEL_TAG]
set -eu
out=$1
tag=${2:-v6.18}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out/src/linux"
base=https://raw.githubusercontent.com/torvalds/linux/$tag
curl -sfL "$base/lib/lzo/lzo1x_compress.c" -o "$out/src/lzo1x_compress.c"
curl -sfL "$base/lib/lzo/lzodefs.h" -o "$out/src/lzodefs.h"
curl -sfL "$base/include/linux/lzo.h" -o "$out/src/linux/lzo.h"
gcc -O2 -I"$here/shim" -I"$out/src" -o "$out/kernel_lzo" "$here/harness.c" "$out/src/lzo1x_compress.c"
echo "built $out/kernel_lzo from $tag"
