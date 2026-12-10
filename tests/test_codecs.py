# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Codec tests against vectors from real compressors (tools/vectors/make_vectors.py).

The kernel-lzo-rle vectors are the output of the kernel's own lib/lzo/lzo1x_compress.c,
i.e. byte-for-byte what zram stores with its default algorithm.
"""

import base64
import hashlib
import json
import lzma
import os

import pytest
from volatility3.plugins.zram_support import codecs
from volatility3.plugins.zram_support.codecs import lz4block, lzo

VECTORS = os.path.join(os.path.dirname(__file__), "vectors", "codec_vectors.json.xz")


def _load():
    with lzma.open(VECTORS, "rt") as handle:
        return json.load(handle)


FIXTURE = _load()
PAGES = FIXTURE["pages"]


def _cases(algorithms, page_only=False):
    for algo in algorithms:
        for page, stream in zip(PAGES, FIXTURE["streams"][algo]):
            if page_only and page["size"] != 4096:
                continue
            yield pytest.param(
                algo, page, base64.b64decode(stream), id=f"{algo}-{page['name']}"
            )


LZO_ALGOS = ["kernel-lzo", "kernel-lzo-rle", "liblzo-1", "liblzo-999"]


@pytest.mark.parametrize("algo,page,stream", list(_cases(LZO_ALGOS)))
def test_lzo_vectors(algo, page, stream):
    out = lzo.decompress(stream, max_output=None)
    assert len(out) == page["size"]
    assert hashlib.sha256(out).hexdigest() == page["sha256"]


def test_kernel_lzo_rle_is_versioned_and_uses_zero_runs():
    streams = [base64.b64decode(s) for s in FIXTURE["streams"]["kernel-lzo-rle"]]
    assert all(lzo.bitstream_version(s) == 1 for s in streams)
    plain = [base64.b64decode(s) for s in FIXTURE["streams"]["kernel-lzo"]]
    assert all(lzo.bitstream_version(s) == 0 for s in plain)
    zero_page = streams[[p["name"] for p in PAGES].index("zero")]
    # The kernel encodes a zero page as a few literals, two zero-run instructions (0001 1LLL,
    # LE16 0xfffc | S, X) and a short literal tail: 41 bytes (plain lzo: 44 bytes of matches).
    assert zero_page.count(b"\xfc\xff") == 2
    assert len(zero_page) == 41


@pytest.mark.parametrize("algo,page,stream", list(_cases(["lz4", "lz4hc"])))
def test_lz4_pure_python_vectors(algo, page, stream):
    out = lz4block.decompress(stream, max_output=None)
    assert hashlib.sha256(out).hexdigest() == page["sha256"]


@pytest.mark.parametrize(
    "algo,page,stream", list(_cases(["lz4", "lz4hc", "zstd", "deflate"], True))
)
def test_registry_vectors(algo, page, stream):
    if codecs.backend(algo) is None:
        with pytest.raises(codecs.CodecUnavailable):
            codecs.decompress(algo, stream)
        return
    out = codecs.decompress(algo, stream)
    assert hashlib.sha256(out).hexdigest() == page["sha256"]


def test_registry_lzo_rle_page():
    names = [p["name"] for p in PAGES]
    i = names.index("heap0")
    stream = base64.b64decode(FIXTURE["streams"]["kernel-lzo-rle"][i])
    assert (
        hashlib.sha256(codecs.decompress("lzo-rle", stream)).hexdigest()
        == PAGES[i]["sha256"]
    )


def test_registry_rejects_wrong_size():
    names = [p["name"] for p in PAGES]
    i = names.index("short64")
    stream = base64.b64decode(FIXTURE["streams"]["kernel-lzo"][i])
    with pytest.raises(codecs.DecompressionError):
        codecs.decompress("lzo", stream)


def test_unknown_and_unsupported_algorithms():
    with pytest.raises(codecs.CodecUnavailable):
        codecs.decompress("842", b"\x00")
    with pytest.raises(codecs.CodecUnavailable):
        codecs.decompress("no-such-algo", b"\x00")
    assert codecs.backend("842") is None


def test_zstd_absent_backend_is_reported(monkeypatch):
    monkeypatch.setattr(codecs, "_zstandard", None)
    monkeypatch.setattr(codecs, "_stdlib_zstd", None)
    assert codecs.backend("zstd") is None
    with pytest.raises(codecs.CodecUnavailable, match="zstandard"):
        codecs.decompress("zstd", b"\x28\xb5\x2f\xfd")


def test_lz4_falls_back_to_pure_python(monkeypatch):
    monkeypatch.setattr(codecs, "_lz4_block", None)
    names = [p["name"] for p in PAGES]
    i = names.index("text0")
    stream = base64.b64decode(FIXTURE["streams"]["lz4"][i])
    assert codecs.backend("lz4") == "pure Python"
    assert (
        hashlib.sha256(codecs.decompress("lz4", stream)).hexdigest()
        == PAGES[i]["sha256"]
    )


# Corrupt streams must raise, never return a partial page as if it were whole.


def _rle_stream(name):
    i = [p["name"] for p in PAGES].index(name)
    return base64.b64decode(FIXTURE["streams"]["kernel-lzo-rle"][i])


@pytest.mark.parametrize("cut", [1, 2, 3, 5, 10])
def test_lzo_truncated_stream_raises(cut):
    stream = _rle_stream("text1")
    with pytest.raises(lzo.LZOError):
        lzo.decompress(stream[:-cut])


def test_lzo_trailing_bytes_raise():
    with pytest.raises(lzo.LZOError, match="trailing"):
        lzo.decompress(_rle_stream("text1") + b"\x00")


def test_lzo_output_limit():
    with pytest.raises(lzo.LZOError, match="output overrun"):
        lzo.decompress(_rle_stream("text1"), max_output=100)


def test_lzo_lookbehind_overrun():
    # First byte 18 = one literal; then 0x84 0x10 = copy 5 bytes from distance (0x10 << 3) + 1 + 1.
    with pytest.raises(lzo.LZOError, match="lookbehind"):
        lzo.decompress(bytes([18, 0x41, 0x84, 0x10, 0x11, 0, 0]))


def test_lzo_unknown_version():
    with pytest.raises(lzo.LZOError, match="version"):
        lzo.decompress(bytes([17, 2, 0x11, 0, 0]))


def test_lzo_minimal_streams():
    # Three literals then end of stream (M4 with distance 16384).
    assert lzo.decompress(bytes([20, 1, 2, 3, 0x11, 0, 0])) == b"\x01\x02\x03"
    # LZO-RLE: one literal 'A', a zero run of ((X << 3) | L) + 4 = (1 << 3 | 2) + 4 = 14, end.
    rle = bytes([17, 1, 18, 0x41, 0x18 | 2, 0xFC, 0xFF, 1, 0x11, 0, 0])
    assert lzo.decompress(rle) == b"A" + bytes(14)
    # The same bytes in a version-0 stream are not a zero run.
    with pytest.raises(lzo.LZOError):
        lzo.decompress(rle[2:])


def test_lz4_corrupt_raises():
    with pytest.raises(lz4block.LZ4Error):
        lz4block.decompress(
            bytes([0x10, 0x41, 0x05, 0x00])
        )  # offset 5 with 1 byte of output
    with pytest.raises(lz4block.LZ4Error):
        lz4block.decompress(b"")
