# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Pure-Python LZO1X and LZO-RLE decompressor.

Written from the Linux kernel's format description,
``Documentation/staging/lzo.rst`` ("LZO stream format as understood by Linux's
LZO decompressor"), which documents bitstream version 0 (``lzo``) and version 1
(``lzo-rle``, the zram default since Linux 5.1). No LZO source code was used.

Every read is bounds-checked: a corrupt or truncated stream raises
:class:`LZOError` and never returns partial data as if it were complete.
"""

from typing import Optional


class LZOError(ValueError):
    """The input is not a valid LZO1X / LZO-RLE stream."""


# First byte value that announces a versioned bitstream (lzo.rst, "First byte encoding": 17).
_VERSION_MARKER = 17
# Shortest versioned stream: marker, version, end-of-stream instruction (3 bytes).
_MIN_VERSIONED_LENGTH = 5
_RLE_VERSION = 1
_M4_BASE_DISTANCE = 16384
_MAX_EXTENSION_ZEROS = 1 << 20


def decompress(src: bytes, max_output: Optional[int] = 4096) -> bytes:
    """Decompresses one LZO1X (version 0) or LZO-RLE (version 1) stream.

    Args:
        src: the compressed stream, exactly as stored (no trailing bytes allowed)
        max_output: the largest acceptable output size (a zram page is 4096 bytes);
            ``None`` means no limit

    Returns:
        The decompressed bytes
    """
    src = bytes(src)
    try:
        return _decompress(src, max_output if max_output is not None else -1)
    except IndexError as excp:
        # Single-byte reads are not checked one by one: reading past the end lands here.
        raise LZOError(f"input overrun (stream of {len(src)} bytes)") from excp


def _extension(src: bytes, ip: int, base: int):
    """Variable-length count: each zero byte adds 255, then a non-zero byte ends it."""
    zeros = 0
    while not src[ip]:
        ip += 1
        zeros += 1
        if zeros > _MAX_EXTENSION_ZEROS:
            raise LZOError("length extension too long")
    return base + zeros * 255 + src[ip], ip + 1


def _decompress(src: bytes, limit: int) -> bytes:
    n = len(src)
    out = bytearray()
    ip = 0
    version = 0

    if n >= _MIN_VERSIONED_LENGTH and src[0] == _VERSION_MARKER:
        version = src[1]
        if version > _RLE_VERSION:
            raise LZOError(f"unknown LZO bitstream version {version}")
        ip = 2
    rle = version == _RLE_VERSION

    # First byte (lzo.rst): values above 17 copy (byte - 17) literals.
    # Fewer than 4 leave state = that count; 4 or more leave state = 4.
    state = 0
    if src[ip] > _VERSION_MARKER:
        count = src[ip] - _VERSION_MARKER
        ip += 1
        if ip + count > n:
            raise LZOError("input overrun in literals")
        out += src[ip : ip + count]
        ip += count
        state = count if count < 4 else 4

    while True:
        inst = src[ip]
        ip += 1
        if inst < 16:
            if state == 0:
                # 0000LLLL with state 0: long literal run, length = 3 + (L ?: 15 + ext).
                length = inst & 15
                if length == 0:
                    length, ip = _extension(src, ip, 15)
                length += 3
                if ip + length > n:
                    raise LZOError("input overrun in literals")
                out += src[ip : ip + length]
                ip += length
                if 0 <= limit < len(out):
                    raise LZOError("output overrun")
                state = 4
                continue
            high = src[ip]
            ip += 1
            if state < 4:
                # 0000DDSS after 1..3 literals: 2 bytes from distance (H << 2) + D + 1.
                length = 2
                distance = (high << 2) + ((inst >> 2) & 3) + 1
            else:
                # 0000DDSS after 4+ literals: 3 bytes from distance (H << 2) + D + 2049.
                length = 3
                distance = (high << 2) + ((inst >> 2) & 3) + 2049
            next_state = inst & 3
        elif inst >= 64:
            # 01LDDDSS (3..4 bytes) or 1LLDDDSS (5..8 bytes) within 2 kB, one extra byte H.
            if inst < 128:
                length = 3 + ((inst >> 5) & 1)
            else:
                length = 5 + ((inst >> 5) & 3)
            distance = (src[ip] << 3) + ((inst >> 2) & 7) + 1
            ip += 1
            next_state = inst & 3
        elif inst >= 32:
            # 001LLLLL: block within 16 kB, length = 2 + (L ?: 31 + ext), then LE16.
            length = inst & 31
            if length == 0:
                length, ip = _extension(src, ip, 31)
            length += 2
            word = src[ip] | (src[ip + 1] << 8)
            ip += 2
            distance = (word >> 2) + 1
            next_state = word & 3
        else:
            # 0001HLLL: block within 16..48 kB, followed by LE16 (DDDDDDDD DDDDDDSS).
            short_length = inst & 7
            high_bit = (inst >> 3) & 1
            if rle and high_bit and src[ip] & 0xFC == 0xFC and src[ip + 1] == 0xFF:
                # Version 1 only: distance 0xbfff means a zero run; a fourth byte X follows.
                # run length = ((X << 3) | LLL) + 4.
                next_state = src[ip] & 3
                run = ((src[ip + 2] << 3) | short_length) + 4
                ip += 3
                out += bytes(run)
            else:
                if short_length:
                    length = short_length + 2
                else:
                    length, ip = _extension(src, ip, 7)
                    length += 2
                word = src[ip] | (src[ip + 1] << 8)
                ip += 2
                distance = _M4_BASE_DISTANCE + (high_bit << 14) + (word >> 2)
                next_state = word & 3
                if distance == _M4_BASE_DISTANCE:
                    # End of stream.
                    break
                run = 0
            if run:
                if 0 <= limit < len(out):
                    raise LZOError("output overrun")
                state = next_state
                if next_state:
                    if ip + next_state > n:
                        raise LZOError("input overrun in literals")
                    out += src[ip : ip + next_state]
                    ip += next_state
                continue

        # Copy <length> bytes from <distance> back in the output.
        size = len(out)
        if distance > size:
            raise LZOError(f"lookbehind overrun: distance {distance} with {size} bytes")
        start = size - distance
        if distance >= length:
            out += out[start : start + length]
        else:
            pattern = out[start:]
            out += (pattern * (length // distance + 1))[:length]
        state = next_state
        if next_state:
            if ip + next_state > n:
                raise LZOError("input overrun in literals")
            out += src[ip : ip + next_state]
            ip += next_state
        if 0 <= limit < len(out):
            raise LZOError("output overrun")

    if ip != n:
        raise LZOError(f"{n - ip} trailing bytes after end of stream")
    return bytes(out)


def bitstream_version(src: bytes) -> int:
    """Returns 1 for an LZO-RLE stream and 0 for a plain LZO1X stream."""
    if len(src) >= _MIN_VERSIONED_LENGTH and src[0] == _VERSION_MARKER:
        return src[1]
    return 0
