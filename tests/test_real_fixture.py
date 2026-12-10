# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Raw values taken from real images, with the SHA-256 each page had inside the guest at fill time.
Written by ``tools/check_truth.py --fixture``:

* ``zram-smoke-6.8``: Ubuntu 6.8.0-147-generic, lzo-rle; obj V1; ZRAM_FLAG_SHIFT 13, ZRAM_SAME
  14, ZRAM_HUGE 17; same-filled word in ``element``.
* ``B-7.0.0-43``: Ubuntu HWE 7.0.0-43-generic, lzo-rle / lz4 / zstd; obj V2; ZRAM_SAME 13,
  ZRAM_HUGE 17; same-filled word in ``handle`` (no union since 6.14); flags in ``attr.flags``.
* ``C-6.1``: Debian 6.1.0-58-cloud-amd64 (zsmalloc built as a module), lzo-rle / lz4 / zstd;
  obj V1; ZRAM_SAME 14, ZRAM_HUGE 17.

Checks every decoding step on real kernel data, without the image: the PTE, the table entry
flags (bit numbers from each kernel's ISF), the zsmalloc obj, and the stored bytes.
"""

import base64
import hashlib
import json
import os

import pytest
from volatility3.plugins.zram_support import codecs, kernel, swap_pte

VECTORS = os.path.join(os.path.dirname(__file__), "vectors")
# name: (ZRAM_FLAG_SHIFT, ZRAM_SAME, ZRAM_HUGE, obj encoding)
KERNELS = {
    "zram-smoke-6.8": (13, 14, 17, kernel.OBJ_V1),
    "B-7.0.0-43": (13, 13, 17, kernel.OBJ_V2),
    "C-6.1": (13, 14, 17, kernel.OBJ_V1),
}


def _load(name):
    with open(os.path.join(VECTORS, f"{name}.pages.json")) as handle:
        return [(name, page) for page in json.load(handle)["pages"]]


ALL_PAGES = [item for name in KERNELS for item in _load(name)]


@pytest.mark.parametrize(
    "name,page",
    ALL_PAGES,
    ids=lambda p: p if isinstance(p, str) else f"{p['kind']}-{p['swap_offset']}",
)
def test_real_page(name, page):
    flag_shift, zram_same, zram_huge, encoding = KERNELS[name]
    pte = int(page["pte"], 16)
    assert swap_pte.decode(pte) == (page["swap_type"], page["swap_offset"])
    flags = int(page["flags"], 16)
    if page["state"] == "same-filled":
        assert flags & (1 << zram_same)
        data = int(page["element"], 16).to_bytes(8, "little") * 512
    else:
        stored = base64.b64decode(page["stored_b64"])
        assert len(stored) == flags & ((1 << flag_shift) - 1)
        assert page["encoding"] == encoding.name
        pfn, index, _ = encoding.decode(int(page["obj"], 16))
        assert (pfn, index) == (int(page["pfn"], 16), page["index"])
        assert page["offset"] == (page["class_size"] * index) % 4096
        if page["state"] == "huge":
            assert flags & (1 << zram_huge) and len(stored) == 4096
            data = stored
        else:
            data = codecs.decompress(page["algorithm"], stored)
    assert hashlib.sha256(data).hexdigest() == page["sha256"]


def test_real_ptes_carry_swap_flag_bits():
    # The kernel set _PAGE_SWP_SOFT_DIRTY (bit 1) and _PAGE_SWP_EXCLUSIVE (bit 3) on these entries.
    assert all(int(p["pte"], 16) & 0x1FF == 0x0A for _, p in ALL_PAGES)


@pytest.mark.parametrize("name", KERNELS)
def test_every_kind_present(name):
    assert {p["state"] for _, p in _load(name)} == {"compressed", "huge", "same-filled"}
