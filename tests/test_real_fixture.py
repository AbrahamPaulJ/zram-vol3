# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Raw values taken from a real image (Ubuntu 6.8.0-147-generic, lzo-rle zram), with the SHA-256
each page had inside the guest at fill time. Written by ``tools/check_truth.py --fixture``.

Checks every decoding step on real kernel data, without the image: the PTE, the table entry
flags (bit numbers from that kernel's ISF: ZRAM_FLAG_SHIFT 13, ZRAM_SAME 14, ZRAM_HUGE 17), the
zsmalloc obj (V1), and the stored bytes.
"""

import base64
import hashlib
import json
import os

import pytest
from volatility3.plugins.zram_support import codecs, kernel, swap_pte

FIXTURE = os.path.join(os.path.dirname(__file__), "vectors", "zram-smoke-6.8.pages.json")
with open(FIXTURE) as _handle:
    PAGES = json.load(_handle)["pages"]

FLAG_SHIFT = 13
ZRAM_SAME = 14
ZRAM_HUGE = 17


@pytest.mark.parametrize("page", PAGES, ids=lambda p: f"{p['kind']}-{p['swap_offset']}")
def test_real_page(page):
    pte = int(page["pte"], 16)
    assert swap_pte.decode(pte) == (page["swap_type"], page["swap_offset"])
    flags = int(page["flags"], 16)
    if page["state"] == "same-filled":
        assert flags & (1 << ZRAM_SAME)
        data = int(page["element"], 16).to_bytes(8, "little") * 512
    else:
        stored = base64.b64decode(page["stored_b64"])
        assert len(stored) == flags & ((1 << FLAG_SHIFT) - 1)
        pfn, index, _ = kernel.OBJ_V1.decode(int(page["obj"], 16))
        assert (pfn, index) == (int(page["pfn"], 16), page["index"])
        assert page["offset"] == (page["class_size"] * index) % 4096
        if page["state"] == "huge":
            assert flags & (1 << ZRAM_HUGE) and len(stored) == 4096
            data = stored
        else:
            data = codecs.decompress(page["algorithm"], stored)
    assert hashlib.sha256(data).hexdigest() == page["sha256"]


def test_real_ptes_carry_swap_flag_bits():
    # The kernel set _PAGE_SWP_SOFT_DIRTY (bit 1) and _PAGE_SWP_EXCLUSIVE (bit 3) on these entries.
    assert all(int(p["pte"], 16) & 0x1FF == 0x0A for p in PAGES)


def test_every_kind_present():
    assert {p["state"] for p in PAGES} == {"compressed", "huge", "same-filled"}
