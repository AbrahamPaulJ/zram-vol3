# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Decompressors for every zram algorithm name (``/sys/block/zramN/comp_algorithm``).

``lzo`` and ``lzo-rle`` are pure Python. ``lz4`` / ``lz4hc`` use the ``lz4`` package when it is
installed and a pure-Python block decoder otherwise. ``zstd`` needs the ``zstandard`` package (or
``compression.zstd`` on Python 3.14+). ``deflate`` uses the standard library. ``842`` is not
supported. A missing backend raises :class:`CodecUnavailable`, which callers report as an absent
value; nothing is guessed.
"""

import zlib
from typing import Callable, Dict, Optional

from . import lz4block, lzo


class CodecError(Exception):
    """Base class for decompression problems."""


class CodecUnavailable(CodecError):
    """The algorithm is known, but no decoder for it is available here."""


class DecompressionError(CodecError):
    """The stored object did not decompress to exactly one page."""


def _optional_import(name: str):
    try:
        return __import__(name, fromlist=["_"])
    except ImportError:
        return None


_lz4_block = _optional_import("lz4.block")
_zstandard = _optional_import("zstandard")
_stdlib_zstd = _optional_import("compression.zstd")


def _lzo(data: bytes, size: int) -> bytes:
    try:
        return lzo.decompress(data, size)
    except lzo.LZOError as excp:
        raise DecompressionError(str(excp)) from excp


def _lz4(data: bytes, size: int) -> bytes:
    if _lz4_block is not None:
        try:
            return _lz4_block.decompress(data, uncompressed_size=size)
        except (
            Exception
        ) as excp:  # lz4.block raises LZ4BlockError, not exported uniformly
            raise DecompressionError(str(excp)) from excp
    try:
        return lz4block.decompress(data, size)
    except lz4block.LZ4Error as excp:
        raise DecompressionError(str(excp)) from excp


def _zstd(data: bytes, size: int) -> bytes:
    if _zstandard is not None:
        try:
            params = _zstandard.get_frame_parameters(data)
        except _zstandard.ZstdError as excp:
            raise DecompressionError(str(excp)) from excp
        if params.dict_id:
            raise CodecUnavailable(f"zstd frame uses dictionary {params.dict_id}")
        try:
            return _zstandard.ZstdDecompressor().decompress(data, max_output_size=size)
        except _zstandard.ZstdError as excp:
            raise DecompressionError(str(excp)) from excp
    if _stdlib_zstd is not None:
        try:
            return _stdlib_zstd.decompress(data)
        except _stdlib_zstd.ZstdError as excp:
            raise DecompressionError(str(excp)) from excp
    raise CodecUnavailable("zstd needs the 'zstandard' package (pip install zstandard)")


def _deflate(data: bytes, size: int) -> bytes:
    try:
        decompressor = zlib.decompressobj(-15)
        result = decompressor.decompress(data, size + 1)
    except zlib.error as excp:
        raise DecompressionError(str(excp)) from excp
    return result


def _unsupported(name: str) -> Callable[[bytes, int], bytes]:
    def decoder(data: bytes, size: int) -> bytes:
        raise CodecUnavailable(f"no decoder for zram algorithm {name!r}")

    return decoder


_DECODERS: Dict[str, Callable[[bytes, int], bytes]] = {
    "lzo": _lzo,
    "lzo-rle": _lzo,
    "lz4": _lz4,
    "lz4hc": _lz4,
    "zstd": _zstd,
    "deflate": _deflate,
    "842": _unsupported("842"),
}


def decompress(algorithm: str, data: bytes, size: int = 4096) -> bytes:
    """Decompresses a zram object stored with ``algorithm`` into exactly ``size`` bytes."""
    decoder = _DECODERS.get(algorithm)
    if decoder is None:
        raise CodecUnavailable(f"unknown zram algorithm {algorithm!r}")
    result = decoder(bytes(data), size)
    if len(result) != size:
        raise DecompressionError(
            f"{algorithm} produced {len(result)} bytes, expected {size}"
        )
    return result


def backend(algorithm: str) -> Optional[str]:
    """Names the implementation that will decode ``algorithm``, or None if there is none."""
    if algorithm in ("lzo", "lzo-rle"):
        return "pure Python"
    if algorithm in ("lz4", "lz4hc"):
        return "lz4 package" if _lz4_block is not None else "pure Python"
    if algorithm == "zstd":
        if _zstandard is not None:
            return "zstandard package"
        if _stdlib_zstd is not None:
            return "compression.zstd"
        return None
    if algorithm == "deflate":
        return "zlib"
    return None


def known_algorithms():
    return sorted(_DECODERS)
