# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""U1: swap cgroup records in both layouts and the process part of the slot owner index.

* Up to 6.13: ``swap_cgroup_ctrl[type].map`` is a ``struct page *[length]``; each page holds 2,048
  ``u16`` ids, read through the page's PFN; memcg ids map through ``mem_cgroup_idr`` (index +
  ``idr_base``); ``kernfs_node.parent``.
* 6.14 and later (7.0, Fedora 6.19): ``map`` is one array of ``struct swap_cgroup { atomic_t
  ids; }``, two ids per word with the even slot in the low half; ids map through an XArray with
  index = id, ``mem_cgroup_private_ids`` (7.0) or ``mem_cgroup_ids`` (Fedora 6.19);
  ``kernfs_node.__parent``.
"""

import dataclasses

import pytest
from volatility3.plugins.zram_support import automagic, owners, swap_pte

from . import synthetic
from .test_layers import BASE, process_layer
from .test_zram_eras import populate

_f = synthetic._field
_b = synthetic._base
_p = synthetic._ptr
_s = synthetic._struct
UL = synthetic.UL


def _cgroup_types(layout):
    parent = "parent" if layout == "pages" else "__parent"
    id_type = "mem_cgroup_id" if layout == "pages" else "mem_cgroup_private_id"
    types = {
        "kernfs_node": {
            "kind": "struct",
            "size": 136,
            "fields": {
                parent: _f(8, _p(_s("kernfs_node"))),
                "name": _f(16, _p(_b("char"))),
            },
        },
        "cgroup": {
            "kind": "struct",
            "size": 512,
            "fields": {"kn": _f(248, _p(_s("kernfs_node")))},
        },
        "cgroup_subsys_state": {
            "kind": "struct",
            "size": 200,
            "fields": {"cgroup": _f(0, _p(_s("cgroup")))},
        },
        id_type: {"kind": "struct", "size": 8, "fields": {"id": _f(0, _b("int"))}},
        "mem_cgroup": {
            "kind": "struct",
            "size": 512,
            "fields": {
                "css": _f(0, _s("cgroup_subsys_state")),
                "id": _f(200, _s(id_type)),
            },
        },
        "idr": {
            "kind": "struct",
            "size": 24,
            "fields": {
                "idr_rt": _f(0, _s("xarray")),
                "idr_base": _f(16, _b("unsigned int")),
            },
        },
        "atomic_t": {
            "kind": "struct",
            "size": 4,
            "fields": {"counter": _f(0, _b("int"))},
        },
    }
    if layout == "pages":
        types["swap_cgroup_ctrl"] = {
            "kind": "struct",
            "size": 24,
            "fields": {"map": _f(0, _p(_p(_s("page")))), "length": _f(8, UL)},
        }
        types["swap_cgroup"] = {
            "kind": "struct",
            "size": 2,
            "fields": {"id": _f(0, _b("short int"))},
        }
    else:
        types["swap_cgroup_ctrl"] = {
            "kind": "struct",
            "size": 8,
            "fields": {"map": _f(0, _p(_s("swap_cgroup")))},
        }
        types["swap_cgroup"] = {
            "kind": "struct",
            "size": 4,
            "fields": {"ids": _f(0, _s("atomic_t"))},
        }
    return types


def build_cgroups(layout, idr_base=1, id_table=None):
    """Swap type 0: slot 5 -> id 7 (/system.slice/u3probe.service), slot 2051 -> id 9 (/user.slice),
    slot 4 -> id 7, slot 6 -> no record; in the array layout slot 5 shares a word with slot 4."""
    m = synthetic.Machine(synthetic.ERAS["6.8" if layout == "pages" else "7.x"])
    z = synthetic.ZramBuilder(m)
    populate(z)
    synthetic.add_swap_areas(m, z)
    m.extra_types.update(_cgroup_types(layout))

    def kn(name, parent):
        node = m.kalloc(136)
        m.write_u64(node + 8, parent)
        m.write_u64(node + 16, m.kstring(name))
        return node

    root = kn("", 0)
    system = kn("system.slice", root)
    service = kn("u3probe.service", system)
    user = kn("user.slice", root)

    def memcg(memcg_id, node):
        cgroup = m.kalloc(512)
        m.write_u64(cgroup + 248, node)
        address = m.kalloc(512)
        m.write_u64(address, cgroup)
        m.write_u32(address + 200, memcg_id)
        return address

    memcgs = {
        1: memcg(1, root),
        7: memcg(7, service),
        9: memcg(9, user),
        12: memcg(5, user),
    }
    xa_node = m.kalloc(576)
    m.write(xa_node, bytes([0]))
    base = idr_base if layout == "pages" else 0
    for memcg_id, address in memcgs.items():
        m.write_u64(xa_node + 40 + 8 * (memcg_id - base), address)
    if layout == "pages":
        idr = m.kalloc(24)
        m.write_u64(idr + 8, xa_node + 2)
        m.write_u32(idr + 16, idr_base)
        m.symbols["mem_cgroup_idr"] = (idr, _s("idr"))
    else:
        xa = m.kalloc(16)
        m.write_u64(xa + 8, xa_node + 2)
        m.symbols[id_table or "mem_cgroup_private_ids"] = (xa, _s("xarray"))

    ctrl = m.kalloc(24 * 23 if layout == "pages" else 8 * 24)
    ids = {5: 7, 4: 7, 2051: 9}
    if layout == "pages":
        pages = [m.alloc_pfn(), m.alloc_pfn()]
        table = m.kalloc(16)
        for i, pfn in enumerate(pages):
            m.write_u64(table + 8 * i, m.page_struct(pfn))
        for slot, memcg_id in ids.items():
            pfn = pages[slot // 2048]
            m.write_phys(pfn, (slot % 2048) * 2, memcg_id.to_bytes(2, "little"))
        m.write_u64(ctrl, table)
        m.write_u64(ctrl + 8, 2)
        m.symbols["swap_cgroup_ctrl"] = (
            ctrl,
            synthetic._array(23, _s("swap_cgroup_ctrl")),
        )
    else:
        array_pfn = m.alloc_pfn()
        array = m.kva(array_pfn)
        for slot, memcg_id in ids.items():
            if slot * 2 < 4096:
                m.write(array + slot * 2, memcg_id.to_bytes(2, "little"))
        m.write_u64(ctrl, array)
        m.symbols["swap_cgroup_ctrl"] = (
            ctrl,
            synthetic._array(24, _s("swap_cgroup_ctrl")),
        )
    context, layer_name, table = m.build()
    module = context.module(table, layer_name, offset=0)
    return owners.SwapCgroups(module)


@pytest.mark.parametrize("layout", ["pages", "array"])
def test_swap_cgroup_ids_and_paths(layout):
    cgroups = build_cgroups(layout)
    assert cgroups.layout == layout
    assert cgroups.memcg_id(0, 5) == 7
    assert cgroups.memcg_id(0, 4) == 7
    assert cgroups.memcg_id(0, 6) is None
    assert cgroups.cgroup(0, 5) == "/system.slice/u3probe.service"
    assert cgroups.path(1) == "/"
    if layout == "pages":
        assert cgroups.memcg_id(0, 2051) == 9  # second page of ids
        assert cgroups.cgroup(0, 2051) == "/user.slice"
        assert cgroups.memcg_id(0, 2 * 2048 + 1) is None  # beyond length
    # No map for swap type 1 (disk swap without accounting here).
    assert cgroups.memcg_id(1, 5) is None
    # An IDR slot whose struct names another id is not trusted.
    assert cgroups.path(12) is None


def test_idr_base_is_added():
    cgroups = build_cgroups("pages", idr_base=0)
    assert set(cgroups.memcgs()) == {1, 7, 9, 12}
    cgroups = build_cgroups("pages", idr_base=1)
    assert set(cgroups.memcgs()) == {1, 7, 9, 12}


def test_no_swap_cgroup_symbol():
    m = synthetic.Machine(synthetic.ERAS["6.8"])
    synthetic.add_swap_areas(m, None)
    context, layer_name, table = m.build()
    cgroups = owners.SwapCgroups(context.module(table, layer_name, offset=0))
    assert not cgroups.available and cgroups.cgroup(0, 1) is None


# Process owners -------------------------------------------------------------------------


@dataclasses.dataclass
class FakeVma:
    vm_start: int
    vm_end: int


class FakeMm(int):
    def get_vma_iter(self):
        return iter(self.vmas)


@dataclasses.dataclass
class FakeTask:
    pid: int
    comm: str
    mm: object
    layer: str

    def add_process_layer(self):
        return self.layer


def test_process_owner_index():
    m = synthetic.Machine(synthetic.ERAS["6.8"])
    z = synthetic.ZramBuilder(m)
    populate(z)
    synthetic.add_swap_areas(m, z)
    pml4 = m.new_address_space()
    resident = m.alloc_pfn()
    m.map(pml4, BASE, resident, synthetic.USER_PTE_FLAGS)
    for i, slot in enumerate([1, 2, 3], start=1):
        m.set_pte(pml4, BASE + i * 4096, swap_pte.encode(0, slot))
    m.set_pte(pml4, BASE + 4 * 4096, swap_pte.encode(1, 9))
    m.set_pte(
        pml4, BASE + 5 * 4096, swap_pte.encode(29, 1)
    )  # migration-type entry: still decoded
    context, layer_name, table = m.build()
    assert automagic.install(context, layer_name, table, 0) == [0]
    proc = process_layer(context, layer_name, pml4)
    mm = FakeMm(0x1000)
    mm.vmas = [FakeVma(BASE, BASE + 6 * 4096)]
    other = FakeMm(0x2000)
    other.vmas = [FakeVma(BASE + 4096, BASE + 2 * 4096)]
    tasks = [
        FakeTask(100, "parent", mm, proc.name),
        FakeTask(101, "thread-group-sharing-mm", mm, proc.name),
        FakeTask(200, "child", other, proc.name),
    ]
    index = owners.SlotOwnerIndex()
    index.add_processes(context, tasks)
    assert index.stats["processes"] == 2
    assert [(o.pid, o.address) for o in index.owners(0, 1)] == [
        (100, BASE + 4096),
        (200, BASE + 4096),
    ]
    assert [(o.pid, o.comm, o.address) for o in index.owners(0, 3)] == [
        (100, "parent", BASE + 3 * 4096)
    ]
    assert [o.pid for o in index.owners(1, 9)] == [100]
    assert index.owners(0, 4) == []
    assert index.owners(0, 2)[0].kind == owners.OWNER_PROCESS


def test_owner_fallbacks_in_the_plugin():
    from volatility3.plugins.zram_support.utilities import ZramUtilities

    class NoCache:
        def swap_cache_pfn(self, slot):
            return 77 if slot == 3 else None

    owners_of = ZramUtilities.slot_owners
    index = owners.SlotOwnerIndex()
    index.add(0, 5, owners.Owner(owners.OWNER_PROCESS, pid=1, address=0x1000))
    assert owners_of(index, NoCache(), 0, 5)[0].pid == 1
    assert owners_of(index, NoCache(), 0, 3)[0].kind == owners.OWNER_SWAP_CACHE
    assert owners_of(index, NoCache(), 0, 0)[0].kind == owners.OWNER_HEADER
    assert owners_of(index, NoCache(), 0, 9)[0].kind == owners.OWNER_NONE
    # --no-owners: no index, nothing is claimed.
    assert owners_of(None, NoCache(), 0, 0)[0].kind == owners.OWNER_NONE


def test_plugins_require_the_versioned_helpers():
    """Every linux.zram plugin declares a VersionRequirement on ZramUtilities (F4)."""
    from volatility3.framework.configuration import requirements
    from volatility3.plugins.linux import zram as zram_plugins
    from volatility3.plugins.zram_support.utilities import ZramUtilities

    plugins = [
        zram_plugins.Devices,
        zram_plugins.Pages,
        zram_plugins.Coverage,
        zram_plugins.Slots,
    ]
    plugins += [zram_plugins.ShmemFiles, zram_plugins.ShmemPages]
    for plugin in plugins:
        found = [
            r
            for r in plugin.get_requirements()
            if isinstance(r, requirements.VersionRequirement)
            and r._component is ZramUtilities
        ]
        assert len(found) == 1, plugin
    assert ZramUtilities.version == (1, 0, 0)


def test_fedora_mem_cgroup_ids_xarray():
    """Fedora 6.19 names the memcg id XArray ``mem_cgroup_ids`` (flat swap_cgroup map, __parent)."""
    cgroups = build_cgroups("array", id_table="mem_cgroup_ids")
    assert set(cgroups.memcgs()) == {1, 7, 9, 12}
    assert cgroups.cgroup(0, 5) == "/system.slice/u3probe.service"
    assert cgroups.cgroup(0, 4) == "/system.slice/u3probe.service"
