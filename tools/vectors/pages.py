# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Deterministic test pages for the codec vectors.

The same generator feeds every compressor (kernel lzo / lzo-rle, liblzo2, lz4, zstd),
so a decoder test only needs the compressed stream plus the SHA-256 of the input.
Each kind targets a decoder path: long literals, short matches, overlapping copies,
zero runs of every length class (LZO-RLE), and streams longer than 16 kB (LZO M4).
"""

import random
import struct
from typing import List, Tuple

PAGE = 4096


def _text(rng: random.Random, size: int, tag: str) -> bytes:
    words = [
        "zram",
        "swap",
        "page",
        "volatility",
        "kernel",
        "process",
        "memory",
        "evidence",
        "bash",
        "history",
        "ssh",
        "root",
        "curl",
        "http://c2.example.invalid/beacon",
        "password=",
        "token",
        "AKIA",
        "/usr/bin/python3",
        "export",
        "PATH",
    ]
    out = bytearray(f"ZRAMGT|{tag}|".encode())
    while len(out) < size:
        out += rng.choice(words).encode() + rng.choice([b" ", b"\n", b"=", b"/", b"; "])
    return bytes(out[:size])


def _heap(rng: random.Random, size: int) -> bytes:
    """Looks like a glibc heap: chunk headers, pointers, small strings, zero padding."""
    out = bytearray()
    base = 0x5555_5555_0000 + rng.randrange(0, 1 << 20) * 16
    while len(out) < size:
        chunk = rng.choice([32, 48, 64, 96, 128, 256])
        out += struct.pack("<QQ", 0, chunk | 1)
        body = bytearray(chunk - 16)
        for i in range(0, len(body) - 8, 8):
            pick = rng.random()
            if pick < 0.3:
                body[i : i + 8] = struct.pack("<Q", base + rng.randrange(0, 4096) * 16)
            elif pick < 0.45:
                body[i : i + 8] = rng.choice(
                    [b"/bin/sh\0", b"HOME=/ro", b"bash\0\0\0\0", b"ls -la\0\0"]
                )
        out += body
    return bytes(out[:size])


def _sparse(rng: random.Random, size: int, max_gap: int) -> bytes:
    """Random bytes separated by zero runs of 1..max_gap bytes."""
    out = bytearray()
    while len(out) < size:
        out += rng.randbytes(rng.randrange(1, 40))
        out += bytes(rng.randrange(1, max_gap + 1))
    return bytes(out[:size])


def generate() -> List[Tuple[str, bytes]]:
    """Returns (name, data) pairs, always in the same order with the same bytes."""
    rng = random.Random(20261211)
    pages: List[Tuple[str, bytes]] = []
    pages.append(("zero", bytes(PAGE)))
    pages.append(("ones", b"\xff" * PAGE))
    for i in range(6):
        pages.append((f"text{i}", _text(rng, PAGE, f"t{i}")))
    for i in range(3):
        pages.append((f"random{i}", rng.randbytes(PAGE)))
    for i in range(4):
        pattern = rng.randbytes(8)
        pages.append((f"pattern{i}", pattern * (PAGE // 8)))
    for i in range(4):
        pages.append(
            (f"halfzero{i}", bytes(PAGE // 2) + _text(rng, PAGE // 2, f"h{i}"))
        )
    for i in range(4):
        pages.append(
            (f"zerotail{i}", _text(rng, 100 + i * 700, f"z{i}").ljust(PAGE, b"\0"))
        )
    for i in range(8):
        pages.append((f"heap{i}", _heap(rng, PAGE)))
    for i, gap in enumerate([3, 8, 30, 300, 2100, 2500]):
        pages.append((f"sparse{i}", _sparse(rng, PAGE, gap)))
    # Exact zero-run lengths around the LZO-RLE limits (4 + 2047) and the low-bits field.
    for run in (4, 5, 8, 11, 12, 255, 256, 2051, 2052, 3000, 4000):
        head = rng.randbytes(20)
        body = head + bytes(run) + rng.randbytes(16)
        pages.append((f"run{run}", body.ljust(PAGE, b"\x5a")[:PAGE]))
    # Short and odd-sized inputs exercise the first-byte and tail encodings.
    for size in (1, 2, 3, 4, 5, 17, 18, 20, 21, 64, 255, 1000):
        pages.append((f"short{size}", rng.randbytes(size)))
    pages.append(("short_text21", _text(rng, 21, "s")))
    # Longer than 16 kB so LZO uses its M4 (16..48 kB distance) instruction.
    block = _text(rng, 3000, "far") + rng.randbytes(1000)
    pages.append(
        ("long48k", (block + _text(rng, 20000, "fill")) * 2 + bytes(3000) + block)
    )
    return pages


def pack(pages: List[Tuple[str, bytes]]) -> bytes:
    """Serialises inputs for the C harness: u32 count, then u32 length + bytes each."""
    out = bytearray(struct.pack("<I", len(pages)))
    for _, data in pages:
        out += struct.pack("<I", len(data)) + data
    return bytes(out)
