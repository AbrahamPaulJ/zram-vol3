# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""ZramSwapLayer, LinuxZramIntel32e, discovery and the automagic on a synthetic kernel.

A process address space maps, page by page: a resident page, swap PTEs to zram slots 1 to 5
(compressed, spanning, same-filled, huge, written back), a disk swap entry (type 1), a migration
entry (type 29) and an empty PTE. The process layer is built the way
``GenericIntelProcess._add_process_layer`` builds it (parent's configuration and class).
"""

import hashlib
import json

import pytest
from volatility3.framework import exceptions
from volatility3.framework.configuration import requirements
from volatility3.plugins.zram_support import automagic, discovery, layers, swap_pte

from . import synthetic
from .test_zram_eras import populate

BASE = 0x7F0000000000


def build(era_name="6.8", with_zram=True, disk_swap=True, swap_cache=False):
    era = synthetic.ERAS[era_name]
    m = synthetic.Machine(era)
    z = synthetic.ZramBuilder(m) if with_zram else None
    expected = populate(z) if z else {}
    synthetic.add_swap_areas(m, z, disk_swap=disk_swap)
    pml4 = m.new_address_space()
    resident = m.alloc_pfn()
    m.write_phys(resident, 0, b"RESIDENT" * 512)
    m.map(pml4, BASE, resident, synthetic.USER_PTE_FLAGS)
    for i, slot in enumerate([1, 2, 3, 4, 5], start=1):
        m.set_pte(pml4, BASE + i * 4096, swap_pte.encode(0, slot))
    m.set_pte(pml4, BASE + 6 * 4096, swap_pte.encode(1, 9))
    m.set_pte(pml4, BASE + 7 * 4096, swap_pte.encode(29, 1234))
    if swap_cache:
        # Slot 5 (written back in zram) is in the swap cache; slot 1 has only a shadow entry.
        cached = m.alloc_pfn()
        m.write_phys(cached, 0, b"SWAPCACH" * 512)
        synthetic.add_swap_cache(m, 0, {5: cached}, shadows=[1])
    context, layer_name, table = m.build()
    return context, layer_name, table, pml4, expected, z


def process_layer(context, parent_name, pml4):
    """Same steps as GenericIntelProcess._add_process_layer (volatility3 2.28.2)."""
    parent = context.layers[parent_name]
    config = parent.build_configuration()
    config["memory_layer"] = parent.config["memory_layer"]
    config["page_map_offset"] = pml4 * 4096
    context.config.splice("temporary.proc", config)
    layer = parent.__class__(context, config_path="temporary.proc", name="proc")
    context.add_layer(layer)
    return layer


@pytest.fixture(params=["6.8", "6.12", "7.x"])
def installed(request):
    context, layer_name, table, pml4, expected, z = build(request.param)
    assert automagic.install(context, layer_name, table, 0) == [0]
    return context, layer_name, pml4, expected, z


def test_install_replaces_kernel_layer(installed):
    context, layer_name, _, _, _ = installed
    kernel_layer = context.layers[layer_name]
    assert type(kernel_layer) is layers.LinuxZramIntel32e
    swap_name = kernel_layer.swap_layer_for(0)
    assert isinstance(context.layers[swap_name], layers.ZramSwapLayer)
    assert kernel_layer.swap_layer_for(1) is None
    assert swap_name in kernel_layer.dependencies
    plain = context.layers[context.layers[swap_name].config["kernel_layer"]]
    assert type(plain).__name__ == "LinuxIntel32e"


def test_process_layer_reads_zram_pages(installed):
    context, layer_name, pml4, expected, _ = installed
    proc = process_layer(context, layer_name, pml4)
    assert type(proc) is layers.LinuxZramIntel32e
    assert proc.read(BASE, 8) == b"RESIDENT"
    for i, slot in enumerate([1, 2, 3, 4], start=1):
        data = proc.read(BASE + i * 4096, 4096)
        assert hashlib.sha256(data).hexdigest() == expected[slot][1], slot
        assert proc.swap_entry(BASE + i * 4096) == (0, slot)
        assert proc.is_valid(BASE + i * 4096, 4096)
    assert proc.swap_entry(BASE) is None


def test_unreadable_pages(installed):
    context, layer_name, pml4, _, _ = installed
    proc = process_layer(context, layer_name, pml4)
    written_back = BASE + 5 * 4096
    assert not proc.is_valid(written_back)
    with pytest.raises(exceptions.InvalidAddressException):
        proc.read(written_back, 16)
    assert proc.read(written_back, 16, pad=True) == bytes(16)
    with pytest.raises(exceptions.SwappedInvalidAddressException) as disk:
        proc.translate(BASE + 6 * 4096)
    assert disk.value.swap_offset == 9 * 4096
    with pytest.raises(exceptions.PagedInvalidAddressException) as migration:
        proc.translate(BASE + 7 * 4096)
    assert not isinstance(migration.value, exceptions.SwappedInvalidAddressException)
    with pytest.raises(exceptions.PagedInvalidAddressException):
        proc.translate(BASE + 8 * 4096)


def test_mapping_includes_zram_pages(installed):
    context, layer_name, pml4, _, _ = installed
    proc = process_layer(context, layer_name, pml4)
    swap_name = proc.swap_layer_for(0)
    mapped = list(proc.mapping(BASE, 9 * 4096, ignore_errors=True))
    # mapping() merges neighbouring pages that are contiguous in the same layer: expand per page.
    by_offset = {}
    for offset, size, mapped_offset, _, layer in mapped:
        for delta in range(0, size, 4096):
            by_offset[offset + delta] = (mapped_offset + delta, layer)
    assert by_offset[BASE][1] == "memory"
    for i, slot in enumerate([1, 2, 3, 4], start=1):
        assert by_offset[BASE + i * 4096] == (slot * 4096, swap_name)
    assert BASE + 5 * 4096 not in by_offset
    padded = proc.read(BASE, 9 * 4096, pad=True)
    assert len(padded) == 9 * 4096


def test_stock_layer_sees_nothing():
    """The "before" view: the same image without the zram layer cannot read the swapped pages."""
    context, layer_name, _, pml4, _, _ = build("6.8")
    proc = process_layer(context, layer_name, pml4)
    assert type(proc).__name__ == "LinuxIntel32e"
    assert proc.read(BASE, 8) == b"RESIDENT"
    for i in range(1, 5):
        assert not proc.is_valid(BASE + i * 4096)


def test_swap_layer_direct_reads():
    context, layer_name, table, _, expected, z = build("6.8")
    automagic.install(context, layer_name, table, 0)
    swap = context.layers[context.layers[layer_name].swap_layer_for(0)]
    assert swap.maximum_address == z.num_slots * 4096 - 1
    across = swap.read(2 * 4096 - 100, 200)
    assert across[:100] == swap.read(2 * 4096 - 100, 100)
    assert across[100:] == swap.read(2 * 4096, 100)
    assert swap.is_valid(4096, 4 * 4096)
    assert not swap.is_valid(4096, 5 * 4096)  # slot 5 is written back
    assert not swap.is_valid(z.num_slots * 4096, 1)
    with pytest.raises(exceptions.LayerException):
        swap.write(4096, b"x")
    assert swap.page(1) is swap.page(1)  # second read comes from the cache


def test_byte_limited_cache():
    cache = layers.ByteLimitedCache(10)
    cache.put("a", b"aaaa")
    cache.put("b", b"bbbb")
    assert cache.get("a") == b"aaaa"  # "a" is now the most recently used
    cache.put("c", b"cccc")  # 12 bytes: the least recently used ("b") goes
    assert cache.get("b") is None
    assert (cache.get("a"), cache.get("c"), cache.bytes, len(cache)) == (
        b"aaaa",
        b"cccc",
        8,
        2,
    )
    cache.put("a", b"aa")  # replacing a key counts only the new value
    assert cache.bytes == 6
    # longer than the whole budget: not kept, nothing evicted
    cache.put("big", b"x" * 11)
    assert cache.get("big") is None and len(cache) == 2
    cache.clear()
    assert (len(cache), cache.bytes) == (0, 0)


def test_swap_layer_caches_are_bounded(monkeypatch):
    context, layer_name, table, _, _, _ = build("6.8")
    automagic.install(context, layer_name, table, 0)
    swap = context.layers[context.layers[layer_name].swap_layer_for(0)]
    swap._cache_pages = 2
    monkeypatch.setattr(layers, "_LOOKUP_CACHE_ENTRIES", 2)
    pages = [swap.page(slot) for slot in (1, 2, 3, 4)]
    assert len(swap._cache) == 2 and list(swap._cache) == [3, 4]
    assert len(swap._swap_cache_pfns) <= 2
    # same bytes after eviction
    assert [swap.page(slot) for slot in (1, 2, 3, 4)] == pages


def test_large_reads_use_a_byte_bounded_cache(installed, monkeypatch):
    """Reads above LARGE_READ_BYTES go to one shared LRU with a byte budget, same bytes as before."""
    context, layer_name, pml4, _, _ = installed
    proc = process_layer(context, layer_name, pml4)
    span = 9 * 4096
    expected = b"".join(
        proc.read(BASE + i, 4096, pad=True) for i in range(0, span, 4096)
    )
    budget = layers.ByteLimitedCache(2 * span)
    monkeypatch.setattr(layers, "LARGE_READ_BYTES", 4096)
    monkeypatch.setattr(layers, "LARGE_READS", budget)
    first = proc.read(BASE, span, pad=True)
    assert first == expected
    assert proc.read(BASE, span, pad=True) is first  # served from the bounded cache
    for start in range(1, 6):  # five more distinct large reads: the budget holds two
        assert proc.read(BASE + start, span - start, pad=True) == expected[start:]
        assert budget.bytes <= budget.max_bytes
    assert len(budget) == 2
    # small reads keep the framework's cache
    assert proc.read(BASE, 16) == expected[:16]
    with pytest.raises(exceptions.InvalidAddressException):
        proc.read(BASE, span)  # without pad the written-back page still fails


def test_discovery():
    context, layer_name, table, _, _, z = build("6.8")
    module = context.module(table, layer_name, offset=0)
    areas = list(discovery.swap_areas(module))
    assert [a.swap_type for a in areas] == [0, 1]
    assert areas[0].is_zram and areas[0].zram_address == z.zram  # canonical address
    assert areas[0].disk_name == "zram0" and areas[0].priority == 100
    assert (
        not areas[1].is_zram
        and areas[1].disk_name == "vda2"
        and areas[1].priority == -2
    )


def test_install_without_zram_changes_nothing():
    context, layer_name, table, _, _, _ = build("6.8", with_zram=False)
    assert automagic.install(context, layer_name, table, 0) is None
    assert type(context.layers[layer_name]).__name__ == "LinuxIntel32e"


def test_automagic_entry_point_and_disable():
    context, layer_name, table, pml4, _, _ = build("6.8")
    requirement = requirements.ModuleRequirement(
        name="kernel", architectures=["Intel64"]
    )
    context.config["plugins.Test.kernel.layer_name"] = layer_name
    context.config["plugins.Test.kernel.symbol_table_name"] = table
    context.config["automagic.LinuxZramSwap.zram_disable"] = True
    magic = automagic.LinuxZramSwap(context, "automagic.LinuxZramSwap")
    magic(context, "plugins.Test", requirement)
    assert type(context.layers[layer_name]).__name__ == "LinuxIntel32e"
    context.config["automagic.LinuxZramSwap.zram_disable"] = False
    magic = automagic.LinuxZramSwap(context, "automagic.LinuxZramSwap")
    magic(context, "plugins.Test", requirement)
    assert type(context.layers[layer_name]) is layers.LinuxZramIntel32e
    proc = process_layer(context, layer_name, pml4)
    assert proc.read(BASE + 3 * 4096, 8) == bytes.fromhex("4847464544434241")


def test_saved_configuration_rebuilds_layers():
    """build_configuration of the new kernel layer carries the swap layers (for --save-config)."""
    context, layer_name, table, _, _, _ = build("6.8")
    automagic.install(context, layer_name, table, 0)
    config = context.layers[layer_name].build_configuration()
    assert config["class"].endswith("LinuxZramIntel32e")
    assert config["swap_layers.number_of_elements"] == 1
    assert config["swap_layers.swap_layers0.class"].endswith("ZramSwapLayer")
    assert config["swap_layers.swap_layers0.swap_type"] == 0


def test_classify(installed):
    context, layer_name, pml4, _, _ = installed
    proc = process_layer(context, layer_name, pml4)
    kinds = [proc.classify(BASE + i * 4096)[0] for i in range(9)]
    assert kinds == ["resident"] + ["swap"] * 7 + ["none"]
    assert proc.classify(0x100000000000)[0] == "unmapped"


def test_swap_cache_takes_precedence():
    context, layer_name, table, pml4, expected, _ = build("6.8", swap_cache=True)
    automagic.install(context, layer_name, table, 0)
    proc = process_layer(context, layer_name, pml4)
    swap = context.layers[proc.swap_layer_for(0)]
    assert swap.swap_cache.available
    assert swap.swap_cache_pfn(5) is not None
    assert swap.swap_cache_pfn(1) is None  # shadow (value) entry: not a page
    assert swap.swap_cache_pfn(2) is None
    assert proc.is_valid(BASE + 5 * 4096)
    assert proc.read(BASE + 5 * 4096, 8) == b"SWAPCACH"
    assert hashlib.sha256(proc.read(BASE + 4096, 4096)).hexdigest() == expected[1][1]


def test_swap_cache_absent_symbols():
    context, layer_name, table, _, _, _ = build("6.8")
    automagic.install(context, layer_name, table, 0)
    swap = context.layers[context.layers[layer_name].swap_layer_for(0)]
    assert not swap.swap_cache.available
    assert swap.swap_cache_pfn(1) is None


def test_swap_cache_large_folio():
    m = synthetic.Machine(synthetic.ERAS["6.8"])
    z = synthetic.ZramBuilder(m)
    populate(z)
    synthetic.add_swap_areas(m, z)
    head = m.alloc_pfn()
    second = m.alloc_pfn()
    assert second == head + 1
    m.write_phys(head, 0, b"FOLIO-P0" * 512)
    m.write_phys(second, 0, b"FOLIO-P1" * 512)
    synthetic.add_swap_cache(m, 0, {}, folios={10: (head, 2)})
    context, layer_name, table = m.build()
    automagic.install(context, layer_name, table, 0)
    swap = context.layers[context.layers[layer_name].swap_layer_for(0)]
    assert swap.swap_cache_pfn(10) == head
    assert swap.swap_cache_pfn(11) == head + 1
    assert swap.read(11 * 4096, 8) == b"FOLIO-P1"


def test_vmcoreinfo_kernel_layer_keeps_its_class():
    """A plain Intel32e kernel layer (VMCOREINFO stacker) becomes ZramIntel32e, not the Linux class.

    PROT_NONE handling differs between the two (LinuxIntel32e treats PROT_NONE PTEs as present),
    so changing the class would change stock plugin output on pages that have nothing to do with
    zram.
    """
    from volatility3.framework.layers import intel

    context, layer_name, table, pml4, expected, _ = build("6.8")
    linux_layer = context.layers[layer_name]
    plain_config = linux_layer.build_configuration()
    plain_config["memory_layer"] = linux_layer.config["memory_layer"]
    context.layers.del_layer(layer_name)
    context.config.splice(linux_layer.config_path, plain_config)
    context.add_layer(intel.Intel32e(context, linux_layer.config_path, layer_name))
    assert automagic.install(context, layer_name, table, 0) == [0]
    kernel_layer = context.layers[layer_name]
    assert type(kernel_layer) is layers.ZramIntel32e
    assert not isinstance(kernel_layer, intel.LinuxIntel32e)
    plain = context.layers[
        context.layers[kernel_layer.swap_layer_for(0)].config["kernel_layer"]
    ]
    assert type(plain) is intel.Intel32e
    proc = process_layer(context, layer_name, pml4)
    assert type(proc) is layers.ZramIntel32e
    assert hashlib.sha256(proc.read(BASE + 4096, 4096)).hexdigest() == expected[1][1]
    # A PROT_NONE PTE is neither a swap entry nor a valid page here, as in stock Intel32e.
    resident_pte = proc._translate_entry(BASE)[0]
    prot_none = (resident_pte & ~1) | (1 << swap_pte.PAGE_BIT_PROTNONE)
    assert not swap_pte.is_swap_pte(prot_none)
    assert not proc._page_is_valid(prot_none)


def test_saved_configuration_reloads():
    """A configuration saved with the layer installed (--save-config) rebuilds it (-c)."""
    from volatility3.framework import contexts, interfaces
    from volatility3.framework.automagic import construct_layers

    era = synthetic.ERAS["6.8"]
    m = synthetic.Machine(era)
    z = synthetic.ZramBuilder(m)
    expected = populate(z)
    synthetic.add_swap_areas(m, z, disk_swap=False)
    pml4 = m.new_address_space()
    m.set_pte(pml4, BASE, swap_pte.encode(0, 1))
    context, layer_name, table = m.build(file_backed=True)
    assert automagic.install(context, layer_name, table, 0) == [0]
    saved = context.layers[layer_name].build_configuration()

    fresh = contexts.Context()
    path = "plugins.Test.kernel.layer_name"
    # Same round trip as vol --save-config / -c: a flat JSON object.
    text = json.dumps(dict(saved), sort_keys=True)
    fresh.config.splice(
        path, interfaces.configuration.HierarchicalDict(json.loads(text))
    )
    requirement = requirements.TranslationLayerRequirement(name="layer_name")
    magic = construct_layers.ConstructionMagic(fresh, "automagic.ConstructionMagic")
    magic(fresh, "plugins.Test.kernel", requirement)
    rebuilt = fresh.layers[fresh.config[path]]
    assert type(rebuilt) is layers.LinuxZramIntel32e
    swap = fresh.layers[rebuilt.swap_layer_for(0)]
    assert isinstance(swap, layers.ZramSwapLayer)
    proc = process_layer(fresh, rebuilt.name, pml4)
    assert hashlib.sha256(proc.read(BASE, 4096)).hexdigest() == expected[1][1]


def test_automagic_leaves_no_resolved_types_behind():
    """A type class set by a plugin after the automagic ran must still apply (linux.ip does this)."""
    from volatility3.framework import objects

    class Marked(objects.StructType):
        pass

    context, layer_name, table, _, _, _ = build("6.8")
    requirement = requirements.ModuleRequirement(
        name="kernel", architectures=["Intel64"]
    )
    context.config["plugins.Test.kernel.layer_name"] = layer_name
    context.config["plugins.Test.kernel.symbol_table_name"] = table
    order = list(context.symbol_space)
    magic = automagic.LinuxZramSwap(context, "automagic.LinuxZramSwap")
    magic(context, "plugins.Test", requirement)
    assert type(context.layers[layer_name]) is layers.LinuxZramIntel32e
    assert list(context.symbol_space) == order
    # swap_info_struct was resolved while finding the swap areas.
    context.symbol_space[table].set_type_class("swap_info_struct", Marked)
    template = context.symbol_space.get_type(table + "!swap_info_struct")
    assert template.vol.object_class is Marked
