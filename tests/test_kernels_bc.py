# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Paths added for real kernels B (Ubuntu HWE 7.0.0-43) and C (Debian 6.1.0-58).

* ``swap_info`` typed as an unsized array (count 0) in the ISF, as dwarf2json emits it for both;
* the kernel version read from the ISF (``linux_banner`` constant data, then struct layouts),
  not from the image banner alone;
* the 6.18+ swap table (``swap_cluster_info.table``) for swap cache lookups, with
  ``SWAPFILE_CLUSTER`` from ``struct swap_table`` or probed, and every hit checked against
  ``folio->swap``.
"""

import pytest
from volatility3.plugins.zram_support import automagic, discovery, kernel, swap_pte, swapcache

from . import synthetic
from .test_layers import BASE, build, process_layer
from .test_zram_eras import populate


def _machine(era_name="6.18", swap_info_count=23):
    m = synthetic.Machine(synthetic.ERAS[era_name])
    z = synthetic.ZramBuilder(m)
    expected = populate(z)
    areas = synthetic.add_swap_areas(m, z, swap_info_count=swap_info_count)
    return m, z, expected, areas


def test_swap_info_without_array_length():
    """Ubuntu 7.0 / Debian 6.1 ISFs type swap_info as ``[0]``: nr_swapfiles bounds the walk."""
    m, z, _, _ = _machine("6.8", swap_info_count=0)
    context, layer_name, table = m.build()
    module = context.module(table, layer_name, offset=0)
    assert module.object_from_symbol("swap_info").vol.count == 0
    areas = list(discovery.swap_areas(module))
    assert [a.swap_type for a in areas] == [0, 1]
    assert areas[0].zram_address == z.zram and areas[1].disk_name == "vda2"
    assert automagic.install(context, layer_name, table, 0) == [0]


def test_version_from_isf_banner_wins_over_image_banner():
    m, _, _, _ = _machine("6.18")
    m.constant_data["linux_banner"] = b"Linux version 7.0.0-43-generic (buildd@x) #43\n\0"
    m.symbols["linux_banner"] = (m.kalloc(64), synthetic._array(0, synthetic._base("char")))
    context, layer_name, table = m.build(banner="Linux version 6.8.0-1 (other kernel)")
    module = context.module(table, layer_name, offset=0)
    assert kernel.isf_banner(module).startswith(b"Linux version 7.0.0-43")
    assert kernel.module_version(module, "Linux version 6.8.0-1") == (7, 0)
    assert kernel.encoding_order(kernel.module_version(module))[0] is kernel.OBJ_V2


def test_version_falls_back_to_banner_then_structure():
    m, _, _, _ = _machine("6.8")
    context, layer_name, table = m.build()
    module = context.module(table, layer_name, offset=0)
    assert kernel.isf_banner(module) is None
    assert kernel.module_version(module, "Linux version 6.8.0-147-generic") == (6, 8)
    assert kernel.module_version(module, None) is None  # synthetic ISF: no zpdesc, no lists

    m, _, _, _ = _machine("6.18")
    m.extra_types["zpdesc"] = {"kind": "struct", "size": 56, "fields": {}}
    context, layer_name, table = m.build()
    module = context.module(table, layer_name, offset=0)
    assert kernel.module_version(module, None) == (6, 14)

    m, _, _, _ = _machine("6.1")
    m.extra_types["size_class"] = {
        "kind": "struct",
        "size": 128,
        "fields": {
            "fullness_list": synthetic._field(
                0, synthetic._array(4, synthetic._struct("list_head"))
            ),
            "size": synthetic._field(64, synthetic._base("int")),
            "objs_per_zspage": synthetic._field(68, synthetic._base("int")),
            "pages_per_zspage": synthetic._field(72, synthetic._base("int")),
        },
    }
    m.extra_types["list_head"] = {"kind": "struct", "size": 16, "fields": {}}
    context, layer_name, table = m.build()
    module = context.module(table, layer_name, offset=0)
    assert kernel.module_version(module, None) == (6, 1)


def _swap_layer(context, layer_name):
    return context.layers[context.layers[layer_name].swap_layer_for(0)]


def test_swap_table_takes_precedence():
    m, z, expected, areas = _machine("6.18")
    cached = m.alloc_pfn()
    m.write_phys(cached, 0, b"SWAPTABL" * 512)
    synthetic.add_swap_table(m, areas["zram"], 0, z.num_slots, {5: cached}, shadows=[1])
    pml4 = m.new_address_space()
    for slot in (1, 2, 5):
        m.set_pte(pml4, BASE + slot * 4096, swap_pte.encode(0, slot))
    context, layer_name, table = m.build()
    automagic.install(context, layer_name, table, 0)
    swap = _swap_layer(context, layer_name)
    assert swap.swap_cache.scheme == swapcache.SCHEME_TABLE
    assert swap.swap_cache_pfn(5) == cached
    assert swap.swap_cache_pfn(1) is None  # shadow
    assert swap.swap_cache_pfn(2) is None  # empty entry
    assert swap.swap_cache_pfn(31) is None
    proc = process_layer(context, layer_name, pml4)
    assert proc.read(BASE + 5 * 4096, 8) == b"SWAPTABL"  # slot 5 is written back in zram
    assert swap.page(1) == swap.device.read_slot(1).data


@pytest.mark.parametrize(
    "cluster_slots,isf_slots",
    [(512, 512), (256, 256), (256, None), (512, None)],
    ids=["512-isf", "256-isf", "256-probed", "512-probed"],
)
def test_swap_table_cluster_size(cluster_slots, isf_slots):
    m, z, _, areas = _machine("6.18")
    m.write_u32(areas["zram"] + 76, 1024)  # swap_info->max beyond one cluster
    first, second, third = m.alloc_pfn(), m.alloc_pfn(), m.alloc_pfn()
    synthetic.add_swap_table(
        m,
        areas["zram"],
        0,
        1024,
        {300: first, 556: second, 44: third},
        cluster_slots=cluster_slots,
        isf_cluster_slots=isf_slots,
    )
    context, layer_name, table = m.build()
    automagic.install(context, layer_name, table, 0)
    cache = _swap_layer(context, layer_name).swap_cache
    # 556 first: with a real 256-slot cluster, probing 512 lands on offset 300's folio, whose
    # folio->swap says 300, so the hit is refused and 256 is tried.
    assert cache.lookup(0, 556) == second
    assert cache.lookup(0, 300) == first
    assert cache.lookup(0, 44) == third
    assert cache.lookup(0, 45) is None
    assert cache.lookup(0, 2000) is None  # beyond swap_info->max
    assert cache.lookup(5, 1) is None  # no such swap type


def test_swap_table_large_folio_and_foreign_entry():
    m, z, _, areas = _machine("6.18")
    head = m.alloc_pfn()
    assert m.alloc_pfn() == head + 1
    m.write_phys(head + 1, 0, b"FOLIO-P1" * 512)
    synthetic.add_swap_table(m, areas["zram"], 0, z.num_slots, {}, folios={10: (head, 2)})
    context, layer_name, table = m.build()
    automagic.install(context, layer_name, table, 0)
    swap = _swap_layer(context, layer_name)
    assert swap.swap_cache_pfn(10) == head
    assert swap.swap_cache_pfn(11) == head + 1
    assert swap.read(11 * 4096, 8) == b"FOLIO-P1"

    # folio->swap naming another swap type: not this slot's page, so no hit.
    m, z, _, areas = _machine("6.18")
    other = m.alloc_pfn()
    synthetic.add_swap_table(m, areas["zram"], 0, z.num_slots, {7: other}, folio_swap_type=1)
    context, layer_name, table = m.build()
    automagic.install(context, layer_name, table, 0)
    assert _swap_layer(context, layer_name).swap_cache_pfn(7) is None


def test_swapper_spaces_scheme():
    """The XArray swap cache (to 6.17) is chosen when ``swapper_spaces`` is a symbol."""
    context, layer_name, table, _, _, _ = build("6.8", swap_cache=True)
    automagic.install(context, layer_name, table, 0)
    assert _swap_layer(context, layer_name).swap_cache.scheme == swapcache.SCHEME_SPACES


def test_swap_info_atomic_inuse_pages():
    """7.0 makes ``swap_info_struct.inuse_pages`` an ``atomic64_t``; discovery reads its counter."""
    import copy

    m, z, _, areas = _machine("6.18")
    info_type = copy.deepcopy(synthetic.build_isf(m.era, {})["user_types"]["swap_info_struct"])
    info_type["fields"]["inuse_pages"] = synthetic._field(128, synthetic._struct("atomic64_t"))
    m.extra_types["swap_info_struct"] = info_type
    m.extra_types["atomic64_t"] = {
        "kind": "struct",
        "size": 8,
        "fields": {"counter": synthetic._field(0, synthetic._base("long int"))},
    }
    m.write_u64(areas["zram"] + 128, 7)
    context, layer_name, table = m.build()
    module = context.module(table, layer_name, offset=0)
    areas_found = list(discovery.swap_areas(module))
    assert areas_found[0].inuse_pages == 7 and areas_found[0].is_zram
    assert automagic.install(context, layer_name, table, 0) == [0]
