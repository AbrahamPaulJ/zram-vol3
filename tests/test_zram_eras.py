# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""zsmalloc + zram decoding on synthetic kernels of every era (see tests/synthetic.py).

Each era gets the same slots: a compressed page in a one-page zspage, a compressed object that
spans two non-adjacent pages, a same-filled page, a huge (uncompressed) page, a written-back
page, an empty slot, a corrupt object header, and (6.2+) a page recompressed with the secondary
algorithm (priority 1). Compressed payloads are real kernel lzo-rle output from the codec vectors.
"""

import base64
import hashlib
import json
import lzma
import os
import random

import pytest
from volatility3.plugins.zram_support import kernel, zram
from volatility3.plugins.zram_support.zsmalloc import ZsPool

from . import synthetic

VECTORS = os.path.join(os.path.dirname(__file__), "vectors", "codec_vectors.json.xz")
with lzma.open(VECTORS, "rt") as _handle:
    _FIXTURE = json.load(_handle)
_NAMES = [p["name"] for p in _FIXTURE["pages"]]


def vector(algo, name):
    i = _NAMES.index(name)
    return base64.b64decode(_FIXTURE["streams"][algo][i]), _FIXTURE["pages"][i][
        "sha256"
    ]


def populate(z):
    """Stores the standard slots; returns {slot: (state, sha256 or None or "error")}."""
    era = z.era
    expected = {}

    text, text_sha = vector("kernel-lzo-rle", "text0")
    z.store_object(1, text, synthetic.class_for(len(text)), 1, 1)
    expected[1] = ("compressed", text_sha)

    heap, heap_sha = vector("kernel-lzo-rle", "heap1")
    class_index = synthetic.class_for(len(heap))
    size = 32 + class_index * 16
    # The object whose start lies in page 0 and whose end lies in page 1 of a 2-page zspage.
    index = next(
        i for i in range(2 * 4096 // size) if size * i < 4096 < size * i + 8 + len(heap)
    )
    placed = z.store_object(2, heap, class_index, 2, index)
    assert placed["spans"]
    expected[2] = ("compressed", heap_sha)

    z.store_same(3, 0x4142434445464748)
    expected[3] = (
        "same-filled",
        hashlib.sha256(bytes.fromhex("4847464544434241") * 512).hexdigest(),
    )

    random_page = random.Random(3).randbytes(4096)
    z.store_huge(4, random_page)
    expected[4] = ("huge", hashlib.sha256(random_page).hexdigest())

    z.store_written_back(5, 77)
    expected[5] = ("written back", None)
    expected[6] = ("empty", None)

    bad, _ = vector("kernel-lzo-rle", "text1")
    z.store_object(7, bad, synthetic.class_for(len(bad)), 1, 0, header_ok=False)
    expected[7] = ("compressed", "error")

    if era.algs == "comp_algs":
        lz4_stream, lz4_sha = vector("lz4", "heap2")
        z.store_object(
            8, lz4_stream, synthetic.class_for(len(lz4_stream)), 1, 2, priority=1
        )
        expected[8] = ("compressed", lz4_sha)
    return expected


def build_era(era_name, encodings=None):
    era = synthetic.ERAS[era_name]
    m = synthetic.Machine(era)
    z = synthetic.ZramBuilder(m)
    expected = populate(z)
    context, layer, table = m.build()
    module = context.module(table, layer, offset=0)
    device = zram.ZramDevice(
        context,
        module,
        z.zram,
        "memory",
        zram.vmemmap_start(module),
        encodings or kernel.encoding_order(era.version),
    )
    return device, expected, z


@pytest.mark.parametrize("era_name", list(synthetic.ERAS))
def test_era_slots(era_name):
    device, expected, z = build_era(era_name)
    assert device.flag_shift == synthetic.ERAS[era_name].flag_shift
    assert device.num_slots == z.num_slots
    for index, (state, sha) in expected.items():
        slot = device.slot(index)
        assert slot.state == state, (index, slot)
        if sha is None:
            with pytest.raises(zram.ZramError):
                device.read_slot(index)
            assert not device.is_readable(index)
        elif sha == "error":
            with pytest.raises(zram.ZramError, match="header"):
                device.read_slot(index)
        else:
            page = device.read_slot(index)
            assert hashlib.sha256(page.data).hexdigest() == sha, (era_name, index)
            assert device.is_readable(index)


@pytest.mark.parametrize("era_name", list(synthetic.ERAS))
def test_era_evidence(era_name):
    device, _, z = build_era(era_name)
    era = synthetic.ERAS[era_name]
    spanning = device.read_slot(2).zs_object
    assert spanning.encoding == era.encoding.name
    assert spanning.next_pfn is not None and spanning.next_pfn != spanning.pfn + 1
    assert not spanning.huge
    huge = device.read_slot(4).zs_object
    assert huge.huge and huge.offset == 0
    same = device.read_slot(3)
    assert same.zs_object is None and same.slot.element == 0x4142434445464748


@pytest.mark.parametrize("era_name", ["6.8", "6.12", "7.x", "6.8/46"])
def test_priority_selects_secondary_algorithm(era_name):
    device, _, _ = build_era(era_name)
    assert device.algorithms[:2] == ["lzo-rle", "lz4"]
    assert device.slot(8).priority == 1
    assert device.slot(8).algorithm == "lz4"
    assert device.slot(1).algorithm == "lzo-rle"


def test_old_kernels_read_compressor_array():
    device, _, _ = build_era("6.1")
    assert device.algorithms == ["lzo-rle"]


@pytest.mark.parametrize("era_name", list(synthetic.ERAS))
def test_encoding_found_when_guessed_wrong(era_name):
    """Start with the wrong encodings first: the header check must still find the right one."""
    era = synthetic.ERAS[era_name]
    wrong_first = [e for e in kernel.ENCODINGS if e is not era.encoding] + [
        era.encoding
    ]
    device, expected, _ = build_era(era_name, encodings=wrong_first)
    page = device.read_slot(1)
    assert hashlib.sha256(page.data).hexdigest() == expected[1][1]
    assert page.zs_object.encoding == era.encoding.name
    assert device.pool.encodings[0] is era.encoding


def test_out_of_range_slot():
    device, _, z = build_era("6.8")
    with pytest.raises(zram.ZramError):
        device.slot(z.num_slots)


def test_obj_encodings_round_trip():
    rng = random.Random(11)
    for encoding in kernel.ENCODINGS:
        for _ in range(1000):
            pfn = rng.randrange(1 << (encoding.physmem_bits - kernel.PAGE_SHIFT))
            index = rng.randrange(1 << min(encoding.index_bits, 15))
            class_index = rng.randrange(255)
            pfn_out, index_out, class_out = encoding.decode(
                encoding.encode(pfn, index, class_index)
            )
            assert (pfn_out, index_out) == (pfn, index)
            assert class_out == (class_index if encoding.class_bits else None)


def test_obj_encoding_bit_layouts():
    # V1 (<= 6.8): ((pfn << 23) | idx) << 1; V2 (6.9+): (pfn << 24) | idx;
    # V3: (pfn << 24) | (class << 15) | idx.
    assert kernel.OBJ_V1.encode(0x12345, 7) == ((0x12345 << 23) | 7) << 1
    assert kernel.OBJ_V2.encode(0x12345, 7) == (0x12345 << 24) | 7
    assert kernel.OBJ_V3.encode(0x12345, 7, 200) == (0x12345 << 24) | (200 << 15) | 7


def test_kernel_version_and_order():
    assert kernel.kernel_version("Linux version 6.8.0-147-generic (buildd@x)") == (6, 8)
    assert kernel.encoding_order((6, 8))[0] is kernel.OBJ_V1
    assert kernel.encoding_order((6, 17))[0] is kernel.OBJ_V2
    assert kernel.encoding_order((7, 3))[0] is kernel.OBJ_V3
    assert kernel.encoding_order((6, 8), five_level=False)[0] is kernel.OBJ_V1_46
    assert kernel.kernel_version(None) is None
    # Every order holds all six layouts, so the header check can always fall back.
    for version in (None, (5, 15), (6, 8), (6, 12), (6, 17), (7, 3)):
        assert sorted(e.name for e in kernel.encoding_order(version)) == sorted(
            e.name for e in kernel.ENCODINGS
        )


def test_46_bit_layouts():
    # Without CONFIG_X86_5LEVEL: _PFN_BITS = 46 - 12 = 34.
    assert kernel.OBJ_V1_46.encode(0x12345, 7) == ((0x12345 << 29) | 7) << 1
    assert kernel.OBJ_V2_46.encode(0x12345, 7) == (0x12345 << 30) | 7
    assert kernel.OBJ_V3_46.encode(0x12345, 7, 200) == (0x12345 << 30) | (200 << 21) | 7


def test_pool_rejects_bad_page_address():
    device, _, _ = build_era("6.8")
    pool: ZsPool = device.pool
    with pytest.raises(Exception, match="not a struct page"):
        pool.pfn_of_page(synthetic.VMEMMAP + 3)


@pytest.mark.parametrize("era_name", list(synthetic.ERAS))
def test_raw_and_bulk_slots_match_object_model(era_name):
    device, _, z = build_era(era_name)
    bulk = list(device.iter_slots(chunk=5))
    assert len(bulk) == z.num_slots
    reference = [device.slot_from_objects(i) for i in range(z.num_slots)]
    assert bulk == reference
    assert [device.slot(i) for i in range(z.num_slots)] == reference


def test_encodings_fit_in_64_bits():
    for encoding in kernel.ENCODINGS:
        pfn_bits = encoding.physmem_bits - kernel.PAGE_SHIFT
        assert (
            pfn_bits + encoding.class_bits + encoding.index_bits + encoding.tag_bits
            == 64
        )
        top = encoding.encode((1 << pfn_bits) - 1, (1 << encoding.index_bits) - 1, 511)
        assert top < 1 << 64


@pytest.mark.parametrize("era_name", list(synthetic.ERAS))
def test_raw_page_and_zspage_reads_match_object_model(era_name):
    device, _, _ = build_era(era_name)
    pool: ZsPool = device.pool
    for index in (1, 2, 4):
        zs_object = device.read_slot(index).zs_object
        page = pool.page_struct(zs_object.pfn)
        private, next_word = pool.page_words(zs_object.pfn)
        assert private == int(page.private)
        assert next_word == int(page.member(attr=pool._next_field))
        zspage = device._module.object(
            object_type="zspage", offset=private, absolute=True
        )
        magic, class_index, huge = pool.zspage_info(private)
        assert (magic, class_index) == (
            int(zspage.magic),
            int(zspage.member(attr="class")),
        )
        if zspage.has_member("huge"):
            assert huge == bool(zspage.huge)
        else:
            assert huge is None


@pytest.mark.parametrize("era_name", ["5.15", "6.8", "7.x"])
def test_huge_is_decided_by_size_not_flag(era_name):
    """As in zram_read_from_zspool: a slot is stored uncompressed only when its size is PAGE_SIZE.
    A ZRAM_HUGE flag on a smaller compressed object (recompression can leave one) is decompressed."""
    era = synthetic.ERAS[era_name]
    m = synthetic.Machine(era)
    z = synthetic.ZramBuilder(m)
    populate(z)
    text, text_sha = vector("kernel-lzo-rle", "text0")
    placed = z.store_object(7, text, synthetic.class_for(len(text)), 1, 1)
    z.entry(7, placed["handle"], len(text) | z.flag("ZRAM_HUGE"))
    context, layer, table = m.build()
    module = context.module(table, layer, offset=0)
    device = zram.ZramDevice(
        context,
        module,
        z.zram,
        "memory",
        zram.vmemmap_start(module),
        kernel.encoding_order(era.version),
    )
    assert device.slot(7).state == zram.STATE_COMPRESSED
    assert device.slot(7).algorithm is not None
    assert hashlib.sha256(device.read_slot(7).data).hexdigest() == text_sha
