# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Measures decompression speed in 4 KiB pages per second for each decoder.

Per page it keeps the fastest of repeated decodes (the PC is shared with VMs and other jobs), and
reports pages / sum of those times. Uses the page-sized streams in tests/vectors/codec_vectors.json.xz (48 pages of mixed kinds:
text, heap-like, sparse, zero runs, patterns, random). Prints one line per decoder.

Usage: python tools/bench_codecs.py [--seconds 2] [--json results/bench_codecs.json]
"""

import argparse
import base64
import json
import lzma
import os
import platform
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tests"))
import conftest  # noqa: E402,F401  (puts the plugin directory on the volatility3.plugins path)
from volatility3.plugins.zram_support import codecs  # noqa: E402
from volatility3.plugins.zram_support.codecs import lz4block, lzo  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=float, default=2.0)
    parser.add_argument(
        "--json", default=None, help="also write the rates to this file"
    )
    args = parser.parse_args()
    with lzma.open(
        os.path.join(HERE, "..", "tests", "vectors", "codec_vectors.json.xz"), "rt"
    ) as f:
        fixture = json.load(f)
    pages = fixture["pages"]

    def streams(algo, kinds=None):
        out = []
        for page, stream in zip(pages, fixture["streams"][algo]):
            if page["size"] != 4096:
                continue
            if kinds and not page["name"].startswith(kinds):
                continue
            out.append(base64.b64decode(stream))
        return out

    typical = ("text", "heap")
    cases = [
        (
            "lzo-rle (pure Python), all kinds",
            lambda s: lzo.decompress(s),
            streams("kernel-lzo-rle"),
        ),
        (
            "lzo-rle (pure Python), text and heap pages",
            lambda s: lzo.decompress(s),
            streams("kernel-lzo-rle", typical),
        ),
        (
            "lzo (pure Python), all kinds",
            lambda s: lzo.decompress(s),
            streams("kernel-lzo"),
        ),
        (
            "lz4 (pure Python), all kinds",
            lambda s: lz4block.decompress(s),
            streams("lz4"),
        ),
        (
            "lz4 (" + str(codecs.backend("lz4")) + ")",
            lambda s: codecs.decompress("lz4", s),
            streams("lz4"),
        ),
        (
            "zstd (" + str(codecs.backend("zstd")) + ")",
            lambda s: codecs.decompress("zstd", s),
            streams("zstd"),
        ),
        (
            "deflate (zlib)",
            lambda s: codecs.decompress("deflate", s),
            streams("deflate"),
        ),
    ]
    print(
        f"python {sys.version.split()[0]}, {len(streams('kernel-lzo-rle'))} page-sized streams per codec"
    )
    report = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "seconds_per_decoder": args.seconds,
        "pages_per_second": {},
        "pages": {},
    }
    for name, func, data in cases:
        if codecs.backend("zstd") is None and name.startswith("zstd"):
            print(f"{name:45s} unavailable")
            report["pages_per_second"][name] = None
            continue
        # Per page, the best of many decodes (the PC is shared, so the fastest run is the least
        # disturbed); the rate is pages / sum of the per-page best times.
        best = [float("inf")] * len(data)
        deadline = time.perf_counter() + args.seconds
        while time.perf_counter() < deadline or best[-1] == float("inf"):
            for i, s in enumerate(data):
                begin = time.perf_counter()
                func(s)
                best[i] = min(best[i], time.perf_counter() - begin)
        count, elapsed = len(data), sum(best)
        print(f"{name:45s} {count / elapsed:10.0f} pages/s")
        report["pages_per_second"][name] = round(count / elapsed)
        report["pages"][name] = count
    if args.json:
        with open(args.json, "w") as handle:
            json.dump(report, handle, indent=1)


if __name__ == "__main__":
    main()
