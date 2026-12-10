# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Builds tests/vectors/codec_vectors.json.xz from the pages in pages.py.

Compressors used (generation only; none is a runtime dependency of the plugin):

* ``kernel-lzo`` / ``kernel-lzo-rle``: the Linux kernel's own lib/lzo/lzo1x_compress.c built as a
  userspace program (kernel_lzo/build.sh, run in Linux or WSL). This is the exact encoder zram uses.
* ``liblzo-1`` / ``liblzo-999``: liblzo2 through the python-lzo package, a second LZO1X encoder whose
  lzo1x_999 mode emits instruction forms the kernel encoder never does.
* ``lz4``, ``lz4hc``: the lz4 package (raw blocks, as zram stores them).
* ``zstd``: the zstandard package (frames with and without the content size).
* ``deflate``: zlib raw deflate (zram's deflate backend stores raw streams).

Usage::

    python tools/vectors/make_vectors.py [--kernel-lzo "wsl -d Ubuntu -- /home/USER/zramvec/kernel_lzo"]
"""

import argparse
import base64
import hashlib
import json
import lzma
import os
import shlex
import struct
import subprocess
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pages as page_source  # noqa: E402

OUTPUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..",
    "..",
    "tests",
    "vectors",
    "codec_vectors.json.xz",
)


def kernel_lzo(command: str, inputs):
    packed = page_source.pack(inputs)
    result = subprocess.run(
        shlex.split(command), input=packed, capture_output=True, check=True
    )
    data = result.stdout
    pos = 0
    lzo_out, rle_out = [], []
    for _ in inputs:
        for target in (lzo_out, rle_out):
            (length,) = struct.unpack_from("<I", data, pos)
            pos += 4
            target.append(data[pos : pos + length])
            pos += length
    if pos != len(data):
        raise RuntimeError("kernel harness output has trailing bytes")
    return lzo_out, rle_out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--kernel-lzo", default=None, help="command that runs the kernel_lzo harness"
    )
    args = parser.parse_args()

    inputs = page_source.generate()
    streams = {}

    if args.kernel_lzo:
        streams["kernel-lzo"], streams["kernel-lzo-rle"] = kernel_lzo(
            args.kernel_lzo, inputs
        )

    try:
        import lzo  # python-lzo (GPL): used here only to generate data, never imported by the plugin

        streams["liblzo-1"] = [lzo.compress(d, 1, False) for _, d in inputs]
        streams["liblzo-999"] = [lzo.compress(d, 9, False) for _, d in inputs]
    except ImportError:
        print("python-lzo not available: skipping liblzo vectors")

    import lz4.block
    import zstandard

    streams["lz4"] = [lz4.block.compress(d, store_size=False) for _, d in inputs]
    streams["lz4hc"] = [
        lz4.block.compress(d, mode="high_compression", store_size=False)
        for _, d in inputs
    ]
    with_size = zstandard.ZstdCompressor(level=3, write_content_size=True)
    without_size = zstandard.ZstdCompressor(level=1, write_content_size=False)
    streams["zstd"] = [
        (with_size if i % 2 == 0 else without_size).compress(d)
        for i, (_, d) in enumerate(inputs)
    ]
    streams["deflate"] = []
    for _, d in inputs:
        compressor = zlib.compressobj(level=6, wbits=-11)
        streams["deflate"].append(compressor.compress(d) + compressor.flush())

    fixture = {
        "pages": [
            {"name": name, "size": len(d), "sha256": hashlib.sha256(d).hexdigest()}
            for name, d in inputs
        ],
        "streams": {
            algo: [base64.b64encode(s).decode() for s in out]
            for algo, out in streams.items()
        },
    }
    os.makedirs(os.path.dirname(OUTPUT), exist_ok=True)
    with lzma.open(OUTPUT, "wt", preset=9) as handle:
        json.dump(fixture, handle)
    for algo, out in streams.items():
        print(f"{algo:16s} {len(out)} streams, {sum(len(s) for s in out)} bytes")
    print(f"wrote {os.path.normpath(OUTPUT)} ({os.path.getsize(OUTPUT)} bytes)")


if __name__ == "__main__":
    main()
