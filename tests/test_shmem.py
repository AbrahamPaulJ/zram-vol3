# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Shmem files (U3) and the slot owner index / swap cgroups (U1) on a synthetic kernel.

The machine holds three shmem superblocks and one other filesystem:

* ``/dev/shm`` (tmpfs): ``a.bin``, 7 pages: page 0 resident, pages 1 to 5 in swap (zram slots 3
  "same-filled", 4 "huge", 5 "written back", 6 "empty", 1 compressed), page 6 a hole;
* ``/mnt/x`` (tmpfs): ``b.bin``, also inode number 2 (tmpfs numbers restart per mount): one page,
  a single value entry stored at ``xa_head`` (slot 2);
* ``shm_mnt`` (internal): ``memfd:evil`` with an order-1 swap entry (slots 1 and 2, two pages)
  and an order-2 resident folio (pages 2 to 5); ``SYSV00001234`` and ``dev/zero``, empty; a
  directory inode (skipped);
* an inode only on ``shmem_swaplist`` (not on any ``s_inodes``) holding a disk swap entry (type 1)
  and an entry of a type that is no swap device (29);
* an ext4 superblock whose files are not shmem;
* on request, ``/mnt/x/torn.bin``, whose page index has lost a part (:data:`TORN`).

``shmem_inode_info`` takes the 6.1 layout (``swaplist`` a direct member) or the 6.8 / 7.0 layout
(``swaplist`` two anonymous levels down).
"""

import hashlib
import io

import pytest
from volatility3.framework import renderers
from volatility3.plugins.linux import zram as zram_plugins
from volatility3.plugins.zram_support import automagic, owners, shmem, xarray

from . import synthetic
from .test_zram_eras import populate

_f = synthetic._field
_b = synthetic._base
_p = synthetic._ptr
_s = synthetic._struct
UL = synthetic.UL
S_IFREG = 0o100644
S_IFDIR = 0o040755

INODE_SIZE = 640
SII_61 = {"swapped": 24, "swaplist": 56, "vfs_inode": 144}
SII_68 = {"swapped": 24, "union": 32, "swaplist_in_union": 16, "vfs_inode": 152}
# How torn.bin loses the node of its pages 64 to 127: the node lies outside the image; it was freed
# (radix_tree_node_rcu_free: slots zero, array XA_RCU_FREE); it now serves another file's index.
TORN = ("unreadable", "freed", "reused")


def _types(layout):
    types = {
        "list_head": {
            "kind": "struct",
            "size": 16,
            "fields": {"next": _f(0, UL), "prev": _f(8, UL)},
        },
        "hlist_head": {"kind": "struct", "size": 8, "fields": {"first": _f(0, UL)}},
        "hlist_node": {
            "kind": "struct",
            "size": 16,
            "fields": {"next": _f(0, UL), "pprev": _f(8, UL)},
        },
        "hlist_bl_node": {
            "kind": "struct",
            "size": 16,
            "fields": {"next": _f(0, UL), "pprev": _f(8, UL)},
        },
        "qstr": {
            "kind": "struct",
            "size": 16,
            "fields": {"name": _f(8, _p(_b("char")))},
        },
        "dentry_d_u": {
            "kind": "union",
            "size": 16,
            "fields": {"d_alias": _f(0, _s("hlist_node"))},
        },
        "dentry": {
            "kind": "struct",
            "size": 192,
            "fields": {
                "d_flags": _f(0, _b("unsigned int")),
                "d_hash": _f(8, _s("hlist_bl_node")),
                "d_parent": _f(24, _p(_s("dentry"))),
                "d_name": _f(32, _s("qstr")),
                "d_inode": _f(48, _p(_s("inode"))),
                "d_u": _f(176, {"kind": "union", "name": "dentry_d_u"}),
            },
        },
        "inode_dentry_union": {
            "kind": "union",
            "size": 16,
            "fields": {"i_dentry": _f(0, _s("hlist_head"))},
        },
        "inode": {
            "kind": "struct",
            "size": INODE_SIZE,
            "fields": {
                "i_mode": _f(0, _b("unsigned int")),
                "i_sb": _f(40, _p(_s("super_block"))),
                "i_mapping": _f(48, _p(_s("address_space"))),
                "i_ino": _f(64, UL),
                "i_size": _f(80, _b("long int")),
                "i_sb_list": _f(280, _s("list_head")),
                "unnamed_field_1": _f(
                    312, {"kind": "union", "name": "inode_dentry_union"}, anonymous=True
                ),
                "i_data": _f(376, _s("address_space")),
            },
        },
        "address_space": {
            "kind": "struct",
            "size": 192,
            "fields": {
                "host": _f(0, _p(_s("inode"))),
                "i_pages": _f(8, _s("xarray")),
                "nrpages": _f(88, UL),
            },
        },
        "super_block": {
            "kind": "struct",
            "size": 1408,
            "fields": {
                "s_list": _f(0, _s("list_head")),
                "s_dev": _f(16, _b("unsigned int")),
                "s_type": _f(40, _p(_s("file_system_type"))),
                "s_inodes": _f(1352, _s("list_head")),
            },
        },
        "file_system_type": {"kind": "struct", "size": 8, "fields": {}},
        "vfsmount": {
            "kind": "struct",
            "size": 16,
            "fields": {"mnt_root": _f(0, UL), "mnt_sb": _f(8, _p(_s("super_block")))},
        },
    }
    if layout == "6.1":
        sii_fields = {
            "swapped": _f(SII_61["swapped"], UL),
            "swaplist": _f(SII_61["swaplist"], _s("list_head")),
            "vfs_inode": _f(SII_61["vfs_inode"], _s("inode")),
        }
    else:
        types["sii_inner"] = {
            "kind": "struct",
            "size": 32,
            "fields": {
                "shrinklist": _f(0, _s("list_head")),
                "swaplist": _f(SII_68["swaplist_in_union"], _s("list_head")),
            },
        }
        types["sii_union"] = {
            "kind": "union",
            "size": 32,
            "fields": {
                "dir_offsets": _f(0, _s("list_head")),
                "unnamed_field_0": _f(
                    0, {"kind": "struct", "name": "sii_inner"}, anonymous=True
                ),
            },
        }
        sii_fields = {
            "swapped": _f(SII_68["swapped"], UL),
            "unnamed_field_0": _f(
                SII_68["union"], {"kind": "union", "name": "sii_union"}, anonymous=True
            ),
            "vfs_inode": _f(SII_68["vfs_inode"], _s("inode")),
        }
    types["shmem_inode_info"] = {"kind": "struct", "size": 800, "fields": sii_fields}
    return types


class World:
    """Builds the shmem objects on a synthetic machine."""

    def __init__(self, m, layout):
        self.m = m
        self.layout = layout
        sii = SII_61 if layout == "6.1" else SII_68
        self.vfs_inode = sii["vfs_inode"]
        self.swaplist_offset = (
            sii["swaplist"]
            if layout == "6.1"
            else sii["union"] + sii["swaplist_in_union"]
        )
        self.swapped_offset = sii["swapped"]
        self.super_blocks = m.kalloc(16)
        self.fs_type = m.kalloc(8)
        self.other_fs = m.kalloc(8)
        self.swaplist = m.kalloc(16)
        self.shm_mnt = m.kalloc(8)
        self._sbs = []
        self._swaplist_nodes = []

    def list_init(self, head):
        self.m.write_u64(head, head)
        self.m.write_u64(head + 8, head)

    def list_add(self, head, node):
        """Appends ``node`` at the tail."""
        m = self.m
        prev = int.from_bytes(
            m.phys[m._phys_of(head + 8) : m._phys_of(head + 8) + 8], "little"
        )
        m.write_u64(node, head)
        m.write_u64(node + 8, prev)
        m.write_u64(prev, node)
        m.write_u64(head + 8, node)

    def superblock(self, dev, shmem_type=True):
        sb_page = self.m.alloc_pfn()
        sb = self.m.kva(sb_page)
        self.m.write_u32(sb + 16, dev)
        self.m.write_u64(sb + 40, self.fs_type if shmem_type else self.other_fs)
        self.list_init(sb + 1352)
        self._sbs.append(sb)
        return sb

    def dentry(self, name, parent=None, hashed=True):
        d = self.m.kalloc(192)
        self.m.write_u64(d + 24, parent if parent else d)
        self.m.write_u64(d + 32 + 8, self.m.kstring(name))
        if hashed:
            self.m.write_u64(d + 8 + 8, d + 0x100)
        return d

    def inode(self, sb, ino, size, mode=S_IFREG, dentry=None, on_sb=True, swapped=0):
        sii_page = self.m.alloc_pfn()
        sii = self.m.kva(sii_page)
        inode = sii + self.vfs_inode
        m = self.m
        m.write_u32(inode, mode)
        m.write_u64(inode + 40, sb)
        m.write_u64(inode + 48, inode + 376)  # i_mapping = &i_data
        m.write_u64(inode + 64, ino)
        m.write_u64(inode + 80, size)
        m.write_u64(inode + 376, inode)
        m.write_u64(sii + self.swapped_offset, swapped)
        if dentry:
            m.write_u64(inode + 312, dentry + 176)
            m.write_u64(dentry + 48, inode)
        if on_sb:
            self.list_add(sb + 1352, inode + 280)
        return inode

    def on_swaplist(self, inode):
        self._swaplist_nodes.append(inode - self.vfs_inode + self.swaplist_offset)

    def node(self, inode, shift):
        """A ``struct xa_node`` of the inode's ``i_pages``."""
        node = self.m.kalloc(576)
        self.m.write(node, bytes([shift]))
        self.m.write_u64(node + 16, inode + 376 + 8)  # array
        return node

    def set_pages(self, inode, entries, nrpages=0, head_entry=None):
        """entries: [(index, order, value)] with order < 6, all in index range 0..4095. Returns
        the top node and the leaves by index // 64."""
        m = self.m
        if head_entry is not None:
            m.write_u64(inode + 376 + 8 + 8, head_entry)
            return None, {}
        top = self.node(inode, 6)
        leaves = {}
        for index, order, value in entries:
            chunk = index >> 6
            if chunk not in leaves:
                leaf = self.node(inode, 0)
                m.write_u64(top + 40 + 8 * chunk, leaf + 2)
                leaves[chunk] = leaf
            slot = index & 63
            m.write_u64(leaves[chunk] + 40 + 8 * slot, value)
            for j in range(1, 1 << order):
                m.write_u64(leaves[chunk] + 40 + 8 * (slot + j), (slot << 2) | 2)
        m.write_u64(inode + 376 + 8 + 8, top + 2)
        m.write_u64(inode + 376 + 88, nrpages)
        return top, leaves

    def finish(self, internal_sb):
        m = self.m
        self.list_init(self.super_blocks)
        for sb in self._sbs:
            self.list_add(self.super_blocks, sb)
        self.list_init(self.swaplist)
        for node in self._swaplist_nodes:
            self.list_add(self.swaplist, node)
        vfsmount = m.kalloc(16)
        m.write_u64(vfsmount + 8, internal_sb)
        m.write_u64(self.shm_mnt, vfsmount)
        m.symbols["super_blocks"] = (self.super_blocks, _s("list_head"))
        m.symbols["shmem_fs_type"] = (self.fs_type, _s("file_system_type"))
        m.symbols["shmem_swaplist"] = (self.swaplist, _s("list_head"))
        m.symbols["shm_mnt"] = (self.shm_mnt, _p(_s("vfsmount")))
        m.extra_types.update(_types(self.layout))


def swap(slot, swap_type=0):
    return xarray.make_swap_entry(swap_type, slot)


def build_world(layout="6.8", era="6.8", cached_slot=None, torn=None):
    m = synthetic.Machine(synthetic.ERAS[era], phys_pages=1024)
    z = synthetic.ZramBuilder(m)
    expected = populate(z)
    synthetic.add_swap_areas(m, z)
    w = World(m, layout)
    sb_shm = w.superblock((0 << 20) | 29)
    sb_x = w.superblock((0 << 20) | 50)
    sb_int = w.superblock((0 << 20) | 1)
    sb_ext4 = w.superblock((254 << 20) | 1, shmem_type=False)

    root_shm = w.dentry("/", hashed=False)
    root_x = w.dentry("/", hashed=False)
    w.inode(sb_shm, 1, 0, mode=S_IFDIR, dentry=root_shm)

    resident = m.alloc_pfn()
    m.write_phys(resident, 0, b"A-PAGE-0" * 512)
    folio = synthetic.Machine.page_struct(m, resident)
    a = w.inode(
        sb_shm, 2, 6 * 4096 + 100, dentry=w.dentry("a.bin", root_shm), swapped=5
    )
    w.set_pages(
        a,
        [
            (0, 0, folio),
            (1, 0, swap(3)),
            (2, 0, swap(4)),
            (3, 0, swap(5)),
            (4, 0, swap(6)),
            (5, 0, swap(1)),
        ],
        nrpages=1,
    )
    w.on_swaplist(a)

    b = w.inode(sb_x, 2, 4096, dentry=w.dentry("b.bin", root_x), swapped=1)
    w.set_pages(b, [], head_entry=swap(2))
    w.on_swaplist(b)

    big = [m.alloc_pfn() for _ in range(4)]
    assert big == list(range(big[0], big[0] + 4))
    for j, pfn in enumerate(big):
        m.write_phys(pfn, 0, bytes([0x40 + j]) * 4096)
    memfd = w.inode(
        sb_int, 7, 6 * 4096, dentry=w.dentry("memfd:evil", hashed=False), swapped=2
    )
    w.set_pages(memfd, [(0, 1, swap(1)), (2, 2, m.page_struct(big[0]))], nrpages=4)
    w.on_swaplist(memfd)
    w.inode(sb_int, 8, 4096, dentry=w.dentry("SYSV00001234", hashed=False))
    w.inode(sb_int, 9, 4096, dentry=w.dentry("dev/zero", hashed=False))

    hidden = w.inode(
        sb_shm,
        99,
        2 * 4096,
        dentry=w.dentry("gone.bin", root_shm, hashed=False),
        on_sb=False,
        swapped=2,
    )
    w.set_pages(hidden, [(0, 0, swap(9, swap_type=1)), (1, 0, swap(4, swap_type=29))])
    w.on_swaplist(hidden)

    w.inode(sb_ext4, 2, 4096, dentry=w.dentry("ext4.txt"))
    names = {"a": a, "b": b, "memfd": memfd, "hidden": hidden}
    if torn is not None:
        names["torn"] = inode = w.inode(
            sb_x, 3, 130 * 4096, dentry=w.dentry("torn.bin", root_x), swapped=3
        )
        top, leaves = w.set_pages(
            inode, [(0, 0, swap(1)), (64, 0, swap(4)), (129, 0, swap(2))]
        )
        w.on_swaplist(inode)
        outside = m.kva(m.phys_pages + 64)
        if torn == "unreadable":
            m.write_u64(top + 40 + 8 * 1, outside + 2)
        elif torn == "freed":
            m.write_u64(leaves[1] + 16, 1)
            m.write_u64(leaves[1] + 40, 0)
        elif torn == "reused":
            m.write_u64(leaves[1] + 16, a + 376 + 8)
        elif torn == "half-written":  # 3 of the 4 slots of an order-2 entry at page 64
            for slot, entry in enumerate((swap(1), 2, 2)):
                m.write_u64(leaves[1] + 40 + 8 * slot, entry)
        elif torn == "root":
            m.write_u64(inode + 376 + 8 + 8, outside + 2)
        else:
            assert torn == "no mapping"
            m.write_u64(inode + 48, 0)
    if cached_slot is not None:
        cached = m.alloc_pfn()
        m.write_phys(cached, 0, b"SWAPCACH" * 512)
        synthetic.add_swap_cache(m, 0, {cached_slot: cached})
        # This world's address_space has nrpages (at 88); the swap cache skips empty spaces.
        spaces = m.symbols["swapper_spaces"][0]
        space = int.from_bytes(
            m.phys[m._phys_of(spaces) : m._phys_of(spaces) + 8], "little"
        )
        m.write_u64(space + 88, 1)
    w.finish(sb_int)
    context, layer_name, table = m.build()
    assert automagic.install(context, layer_name, table, 0) == [0]
    module = context.module(table, layer_name, offset=0)
    mounts = {sb_shm: "/dev/shm", sb_x: "/mnt/x"}
    reader = shmem.ShmemReader(context, module, mounts)
    return context, module, reader, expected, names, {"pfns": big, "resident": resident}


@pytest.fixture(scope="module", params=[("6.1", "6.1"), ("6.8", "6.8"), ("6.8", "7.x")])
def world(request):
    layout, era = request.param
    return build_world(layout, era)


def _by_inode(reader):
    return {f.inode: f for f in reader.files()}


def test_enumerates_shmem_files_with_paths_and_kinds(world):
    _, _, reader, _, names, _ = world
    files = _by_inode(reader)
    by_path = {f.path: f for f in files.values()}
    assert set(by_path) == {
        "/dev/shm/a.bin",
        "/mnt/x/b.bin",
        "/memfd:evil",
        "/SYSV00001234",
        "/dev/zero",
        "/dev/shm/gone.bin",
    }
    a, b = by_path["/dev/shm/a.bin"], by_path["/mnt/x/b.bin"]
    # Same inode number on two tmpfs mounts: told apart by superblock.
    assert a.ino == b.ino == 2 and a.superblock != b.superblock
    assert (a.kind, a.mount_point, a.unlinked, a.npages, a.device) == (
        shmem.KIND_TMPFS,
        "/dev/shm",
        False,
        7,
        "0:29",
    )
    memfd = by_path["/memfd:evil"]
    assert (memfd.kind, memfd.unlinked, memfd.mount_point) == (
        shmem.KIND_MEMFD,
        True,
        None,
    )
    assert by_path["/SYSV00001234"].kind == shmem.KIND_SYSV
    assert by_path["/dev/zero"].kind == shmem.KIND_SHARED_ANON
    hidden = by_path["/dev/shm/gone.bin"]
    assert hidden.inode == names["hidden"] and hidden.unlinked
    assert {f.inode for f in files.values() if f.on_swaplist} == {
        names["a"],
        names["b"],
        names["memfd"],
        names["hidden"],
    }
    assert a.swapped == 5 and a.nrpages == 1


def test_swaplist_offset_in_both_layouts(world):
    _, _, reader, _, names, _ = world
    assert reader.swaplist_inodes() == {
        names["a"],
        names["b"],
        names["memfd"],
        names["hidden"],
    }


def test_pages_of_a_tmpfs_file(world):
    _, _, reader, expected, names, extra = world
    a = reader.describe(names["a"])
    pages = list(reader.pages(a))
    assert [p.index for p in pages] == [0, 1, 2, 3, 4, 5]  # page 6 is a hole
    assert (
        pages[0].source == shmem.SOURCE_RESIDENT and pages[0].data == b"A-PAGE-0" * 512
    )
    assert pages[0].pfn == extra["resident"]
    assert [(p.swap_type, p.swap_offset) for p in pages[1:]] == [
        (0, 3),
        (0, 4),
        (0, 5),
        (0, 6),
        (0, 1),
    ]
    assert hashlib.sha256(pages[1].data).hexdigest() == expected[3][1]
    assert hashlib.sha256(pages[2].data).hexdigest() == expected[4][1]
    assert (
        pages[3].source == shmem.SOURCE_UNREADABLE and "written back" in pages[3].error
    )
    assert pages[4].source == shmem.SOURCE_UNREADABLE
    assert pages[5].source == shmem.SOURCE_ZRAM
    assert hashlib.sha256(pages[5].data).hexdigest() == expected[1][1]


def test_single_entry_at_xa_head(world):
    _, _, reader, expected, names, _ = world
    pages = list(reader.pages(reader.describe(names["b"])))
    assert [(p.index, p.swap_offset) for p in pages] == [(0, 2)]
    assert hashlib.sha256(pages[0].data).hexdigest() == expected[2][1]


def test_multi_index_swap_entry_and_large_folio(world):
    """An order-1 swap entry covers two consecutive slots; an order-2 folio four struct pages."""
    _, _, reader, expected, names, extra = world
    pages = list(reader.pages(reader.describe(names["memfd"])))
    assert [(p.index, p.order, p.swap_offset) for p in pages[:2]] == [
        (0, 1, 1),
        (1, 1, 2),
    ]
    assert hashlib.sha256(pages[0].data).hexdigest() == expected[1][1]
    assert hashlib.sha256(pages[1].data).hexdigest() == expected[2][1]
    folio_pages = pages[2:]
    assert [(p.index, p.order, p.pfn) for p in folio_pages] == [
        (2 + j, 2, extra["pfns"][0] + j) for j in range(4)
    ]
    assert [p.data[:1] for p in folio_pages] == [bytes([0x40 + j]) for j in range(4)]
    assert list(reader.swap_entries(reader.describe(names["memfd"]))) == [
        (0, 0, 1),
        (1, 0, 2),
    ]


def test_large_folio_of_a_kernel_before_multi_index_entries():
    """Up to 5.16 every page of a large folio has its own entry, and all of them point at the head
    page: the page is found through the head's ``index`` (``find_subpage``), not the entry."""
    m = synthetic.Machine(synthetic.ERAS["5.15"])
    w = World(m, "6.1")  # 5.15 has swaplist as a direct member too
    sb = w.superblock(29)
    pfns = [m.alloc_pfn() for _ in range(8)]
    assert pfns == list(range(pfns[0], pfns[0] + 8))
    for j, pfn in enumerate(pfns):
        m.write_phys(pfn, 0, bytes([0x50 + j]) * 4096)
    head = m.page_struct(pfns[0])
    m.write_u64(head + 32, 64)  # page.index: the folio holds pages 64 to 71
    single, foreign = m.alloc_pfn(), m.alloc_pfn()
    m.write_u64(m.page_struct(single) + 32, 3)
    m.write_u64(m.page_struct(foreign) + 32, 5000)  # by now a page of some other file
    inode = w.inode(sb, 5, 72 * 4096, dentry=w.dentry("thp.bin"))
    entries = [(3, 0, m.page_struct(single)), (4, 0, m.page_struct(foreign))]
    # Page 64 is left out: the walk must not need the first page of the folio.
    w.set_pages(inode, entries + [(64 + j, 0, head) for j in range(1, 8)])
    w.finish(sb)
    context, layer_name, table = m.build()
    reader = shmem.ShmemReader(context, context.module(table, layer_name, offset=0))
    pages = {page.index: page for page in reader.pages(reader.describe(inode))}
    assert (pages[3].source, pages[3].pfn) == (shmem.SOURCE_RESIDENT, single)
    assert (pages[4].source, pages[4].data) == (shmem.SOURCE_UNREADABLE, None)
    for j in range(1, 8):
        assert (pages[64 + j].order, pages[64 + j].pfn) == (0, pfns[j])
        assert pages[64 + j].data == bytes([0x50 + j]) * 4096


def test_disk_swap_and_non_swap_types(world):
    _, _, reader, _, names, _ = world
    pages = list(reader.pages(reader.describe(names["hidden"])))
    assert [p.source for p in pages] == [shmem.SOURCE_DISK, shmem.SOURCE_NOT_SWAP]
    assert not any(p.readable for p in pages)


def test_pages_beyond_i_size_are_not_reported(world):
    _, _, reader, _, names, _ = world
    memfd = reader.describe(names["memfd"])
    memfd.size = 3 * 4096
    assert [p.index for p in reader.pages(memfd)] == [0, 1, 2]


def test_owner_index_from_shmem(world):
    _, _, reader, _, names, _ = world
    index = owners.SlotOwnerIndex()
    index.add_shmem(reader, reader.files())
    owned = index.owners(0, 1)
    assert sorted((o.path, o.page_index) for o in owned) == [
        ("/dev/shm/a.bin", 5),
        ("/memfd:evil", 0),
    ]
    assert sorted((o.path, o.page_index) for o in index.owners(0, 2)) == [
        ("/memfd:evil", 1),
        ("/mnt/x/b.bin", 0),
    ]
    assert index.owners(1, 9)[0].path == "/dev/shm/gone.bin"
    assert index.owners(0, 7) == []
    assert index.stats["shmem files"] == 4


def test_member_offset_finds_nested_anonymous_members(world):
    context, module, _, _, _, _ = world
    sii = module.get_type("shmem_inode_info")
    offset = shmem.member_offset(context, sii, "swaplist")
    assert offset in (SII_61["swaplist"], SII_68["union"] + SII_68["swaplist_in_union"])
    assert shmem.member_offset(context, sii, "no_such_member") is None
    assert shmem.member_offset(context, module.get_type("inode"), "i_dentry") == 312


def test_kernel_dev():
    assert shmem.kernel_dev((8 << 20) | 3) == "8:3"


def test_swapped_page_in_the_swap_cache():
    """A shmem page whose slot is empty in zram but held by the swap cache is read from there."""
    _, _, reader, _, names, _ = build_world("6.8", "6.8", cached_slot=6)
    pages = list(reader.pages(reader.describe(names["a"])))
    assert (pages[4].swap_offset, pages[4].source) == (6, shmem.SOURCE_SWAP_CACHE)
    assert pages[4].data == b"SWAPCACH" * 512 and pages[4].pfn is not None


class Dump(io.BytesIO):
    """What ``PluginInterface.open`` gives a plugin; keeps its bytes when closed."""

    def close(self):
        self.content = self.getvalue()
        super().close()


def run_plugin(monkeypatch, plugin, reader, inodes, dump=False):
    """({column: value} per row, dumped files) of a shmem plugin run over these inodes."""
    dumps = []

    class Self:
        context = None
        config = {"kernel": "kernel", "dump": dump}
        _generator = staticmethod(lambda: iter(()))

        @staticmethod
        def open(name):
            dumps.append(Dump())
            dumps[-1].preferred_filename = name
            return dumps[-1]

    files = [reader.describe(inode) for inode in inodes]
    monkeypatch.setattr(
        zram_plugins, "_shmem_files", lambda *_: ((reader, f, []) for f in files)
    )
    columns = [column.name for column in plugin.run(Self()).columns]
    rows = [dict(zip(columns, row)) for _, row in plugin._generator(Self())]
    return rows, [handle.content for handle in dumps]


@pytest.mark.parametrize("torn", TORN)
def test_a_lost_index_node_is_not_a_hole(torn, monkeypatch, caplog):
    """The 64 pages under a lost node are unknown: ShmemPages lists them as one row, ShmemFiles
    counts them as unreadable and gives no SHA-256. The pages before and after it, and the other
    files, are not affected."""
    _, _, reader, expected, names, _ = build_world(torn=torn)
    pages = list(reader.pages(reader.describe(names["torn"])))
    assert [(p.index, p.source, p.order, p.count) for p in pages] == [
        (0, shmem.SOURCE_ZRAM, 0, 1),
        (64, shmem.SOURCE_INDEX, 6, 64),
        (129, shmem.SOURCE_ZRAM, 0, 1),
    ]
    assert "1 part(s) of its page index" in caplog.text

    inodes = [names["torn"], names["b"]]
    rows, dumps = run_plugin(
        monkeypatch, zram_plugins.ShmemFiles, reader, inodes, dump=True
    )
    lost, whole = rows
    counts = ("Pages", "Resident", "Swapped", "Recovered", "Unreadable", "Holes")
    # Holes: 1 to 63 and 128, whose slots were read and are empty.
    assert [lost[name] for name in counts] == [130, 0, 2, 2, 64, 64]
    assert isinstance(lost["SHA-256"], renderers.UnreadableValue)
    assert [whole[name] for name in counts] == [1, 0, 1, 1, 0, 0]
    assert whole["SHA-256"] == hashlib.sha256(dumps[1]).hexdigest() == expected[2][1]
    # The dump keeps every page at its place, zeros where nothing is known.
    assert len(dumps[0]) == 130 * 4096
    assert hashlib.sha256(dumps[0][:4096]).hexdigest() == expected[1][1]
    assert not any(dumps[0][4096 : 129 * 4096])
    assert hashlib.sha256(dumps[0][129 * 4096 :]).hexdigest() == expected[2][1]

    rows, _ = run_plugin(monkeypatch, zram_plugins.ShmemPages, reader, inodes)
    assert [(row["Page index"], row["Source"], row["Entry order"]) for row in rows] == [
        (0, "zram", 0),
        (64, "index unreadable", 6),
        (129, "zram", 0),
        (0, "zram", 0),
    ]
    assert isinstance(rows[1]["SHA-256"], renderers.UnreadableValue)


def test_a_half_written_large_entry_gives_no_hash(monkeypatch, caplog):
    """Three of an entry's four slots are written: two pages are read, the third is unknown."""
    _, _, reader, _, names, _ = build_world(torn="half-written")
    (row,), _ = run_plugin(
        monkeypatch, zram_plugins.ShmemFiles, reader, [names["torn"]]
    )
    counts = ("Pages", "Recovered", "Unreadable", "Holes")
    assert [row[name] for name in counts] == [130, 4, 1, 125]
    assert isinstance(row["SHA-256"], renderers.UnreadableValue)
    assert "1 part(s) of its page index" in caplog.text


@pytest.mark.parametrize("torn", ["root", "no mapping"])
def test_a_lost_root_loses_the_whole_file(torn, monkeypatch):
    _, _, reader, _, names, _ = build_world(torn=torn)
    (row,), _ = run_plugin(
        monkeypatch, zram_plugins.ShmemFiles, reader, [names["torn"]]
    )
    assert (row["Pages"], row["Unreadable"], row["Holes"]) == (130, 130, 0)
    assert isinstance(row["SHA-256"], renderers.UnreadableValue)
    (page,) = reader.pages(reader.describe(names["torn"]))
    assert (page.index, page.order, page.count) == (0, 8, 130)
    # A lost part ends with the file, and one that starts past its end is not reported.
    shorter = reader.describe(names["torn"])
    shorter.size = 0
    assert list(reader.pages(shorter)) == []


def test_a_huge_sparse_file_is_listed_but_not_rebuilt(monkeypatch, caplog):
    """A 2 TiB memfd with one page (.NET keeps such a file per process): the counts are right, no
    zeros are made for the holes, and the hash and the dump are "not applicable"."""
    _, _, reader, _, names, _ = build_world()
    describe = reader.describe

    def huge(inode):
        shmem_file = describe(inode)
        if inode == names["memfd"]:
            shmem_file.size = 2 << 40
        return shmem_file

    monkeypatch.setattr(reader, "describe", huge)
    (row, other), dumps = run_plugin(
        monkeypatch, zram_plugins.ShmemFiles, reader, [names["memfd"], names["b"]], True
    )
    counts = ("Pages", "Resident", "Swapped", "Recovered", "Unreadable", "Holes")
    assert [row[name] for name in counts] == [1 << 29, 4, 2, 2, 0, (1 << 29) - 6]
    for name in ("SHA-256", "File output"):
        assert isinstance(row[name], renderers.NotApplicableValue)
    assert "neither hashed nor dumped" in caplog.text
    # The next file is rebuilt as always.
    assert len(dumps) == 1 and other["SHA-256"] == hashlib.sha256(dumps[0]).hexdigest()


def test_slots_of_a_lost_part_get_no_owner(caplog):
    """The owner index keeps the rest of the file and says that a part of it is missing."""
    _, _, reader, _, names, _ = build_world(torn="freed")
    index = owners.SlotOwnerIndex()
    index.add_shmem(reader, [reader.describe(names["torn"])])
    assert [o.page_index for o in index.owners(0, 1)] == [0]
    assert [o.page_index for o in index.owners(0, 2)] == [129]
    assert index.owners(0, 4) == []
    assert "/mnt/x/torn.bin" in caplog.text and "not holes" in caplog.text
