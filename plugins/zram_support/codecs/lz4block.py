# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Pure-Python LZ4 block decoder, used when the ``lz4`` package is not installed.

Follows the LZ4 block format description (lz4/doc/lz4_Block_format.md): a sequence is a
token (high nibble literal count, low nibble match length - 4, each extended by 255-bytes
when 15), the literals, then a little-endian 16-bit offset. The last sequence has literals only.
zram stores raw blocks (no frame, no size prefix) for both ``lz4`` and ``lz4hc``.
"""

from typing import Optional

_MIN_MATCH = 4


class LZ4Error(ValueError):
    """The input is not a valid LZ4 block."""


def decompress(src: bytes, max_output: Optional[int] = 4096) -> bytes:
    """Decompresses one raw LZ4 block."""
    src = bytes(src)
    n = len(src)
    out = bytearray()
    ip = 0
    limit = max_output if max_output is not None else -1

    def extended(value: int) -> int:
        nonlocal ip
        if value != 15:
            return value
        while True:
            if ip >= n:
                raise LZ4Error("input overrun in length")
            byte = src[ip]
            ip += 1
            value += byte
            if byte != 255:
                return value

    if n == 0:
        raise LZ4Error("empty block")
    while True:
        if ip >= n:
            raise LZ4Error("input overrun at token")
        token = src[ip]
        ip += 1
        count = extended(token >> 4)
        if ip + count > n:
            raise LZ4Error("input overrun in literals")
        out.extend(src[ip : ip + count])
        ip += count
        if 0 <= limit < len(out):
            raise LZ4Error("output overrun")
        if ip == n:
            break
        if ip + 2 > n:
            raise LZ4Error("input overrun at offset")
        offset = src[ip] | (src[ip + 1] << 8)
        ip += 2
        if offset == 0 or offset > len(out):
            raise LZ4Error(f"invalid offset {offset}")
        length = extended(token & 15) + _MIN_MATCH
        start = len(out) - offset
        if offset >= length:
            out.extend(out[start : start + length])
        else:
            pattern = bytes(out[start:])
            out.extend((pattern * (length // offset + 1))[:length])
        if 0 <= limit < len(out):
            raise LZ4Error("output overrun")
    return bytes(out)
