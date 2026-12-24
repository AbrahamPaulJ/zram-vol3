# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""A synthetic x86_64 Linux "machine" for unit tests: physical memory, 4-level page tables, a
direct map, a vmemmap ``struct page`` array, and an ISF describing the kernel types zram uses.

Each kernel era (5.15, 6.1, 6.8, 6.12, 6.14, 6.18, 7.x, and 46-bit builds) changes the ISF the way the real kernel did:
``enum zram_pageflags`` values, the ``zram_table_entry`` layout, the zspage ``huge`` bit, the
``struct page`` word that links zspage pages, ``compressor`` vs ``comp_algs``, and the zsmalloc
obj encoding. Field offsets of shared structs follow the real Ubuntu 6.8.0-147 ISF.
"""

import base64
import dataclasses
import json
import os
import struct
import tempfile
from typing import Dict, List, Optional, Tuple

from volatility3.framework import contexts
from volatility3.framework.layers import intel, physical
from volatility3.framework.symbols import intermed
from volatility3.plugins.zram_support import kernel

PAGE = 4096
DIRECT_MAP = 0xFFFF888000000000
VMEMMAP = 0xFFFFEA0000000000
PAGE_STRUCT_SIZE = 64
PTE_FLAGS = 0x63  # present | rw | accessed | dirty
USER_PTE_FLAGS = 0x67  # + user


@dataclasses.dataclass(frozen=True)
class Era:
    name: str
    version: Tuple[int, int]
    flags: Tuple[str, ...]
    flag_shift: int
    entry: str  # "union_ul", "uint_lock", "handle_uint", "handle_ul", "attr"
    zspage_huge: bool
    next_field: str  # "index", "__folio_index"
    algs: str  # "compressor" or "comp_algs"
    encoding: kernel.ObjEncoding


_OLD_FLAGS = (
    "ZRAM_LOCK",
    "ZRAM_SAME",
    "ZRAM_WB",
    "ZRAM_UNDER_WB",
    "ZRAM_HUGE",
    "ZRAM_IDLE",
)
_PRIO = ("ZRAM_INCOMPRESSIBLE", "ZRAM_COMP_PRIORITY_BIT1", "ZRAM_COMP_PRIORITY_BIT2")
_NEW_FLAGS = (
    "ZRAM_SAME",
    "ZRAM_ENTRY_LOCK",
    "ZRAM_WB",
    "ZRAM_PP_SLOT",
    "ZRAM_HUGE",
    "ZRAM_IDLE",
)

ERAS = {
    "5.15": Era(
        "5.15",
        (5, 15),
        _OLD_FLAGS,
        24,
        "union_ul",
        False,
        "index",
        "compressor",
        kernel.OBJ_V1,
    ),
    "6.1": Era(
        "6.1",
        (6, 1),
        _OLD_FLAGS,
        13,
        "union_ul",
        True,
        "index",
        "compressor",
        kernel.OBJ_V1,
    ),
    "6.8": Era(
        "6.8",
        (6, 8),
        _OLD_FLAGS + _PRIO,
        13,
        "union_ul",
        True,
        "index",
        "comp_algs",
        kernel.OBJ_V1,
    ),
    "6.12": Era(
        "6.12",
        (6, 12),
        ("ZRAM_SAME", "ZRAM_WB", "ZRAM_UNDER_WB", "ZRAM_HUGE", "ZRAM_IDLE") + _PRIO,
        13,
        "uint_lock",
        True,
        "index",
        "comp_algs",
        kernel.OBJ_V2,
    ),
    # 6.14: the handle/element union is gone (commit b4444a849f18); flags still unsigned int + lock.
    "6.14": Era(
        "6.14",
        (6, 14),
        ("ZRAM_SAME", "ZRAM_WB", "ZRAM_PP_SLOT", "ZRAM_HUGE", "ZRAM_IDLE") + _PRIO,
        13,
        "handle_uint",
        True,
        "index",
        "comp_algs",
        kernel.OBJ_V2,
    ),
    "6.18": Era(
        "6.18",
        (6, 18),
        _NEW_FLAGS + _PRIO,
        13,
        "handle_ul",
        True,
        "__folio_index",
        "comp_algs",
        kernel.OBJ_V2,
    ),
    # Built without CONFIG_X86_5LEVEL (possible up to 6.15): MAX_POSSIBLE_PHYSMEM_BITS = 46.
    "6.8/46": Era(
        "6.8/46",
        (6, 8),
        _OLD_FLAGS + _PRIO,
        13,
        "union_ul",
        True,
        "index",
        "comp_algs",
        kernel.OBJ_V1_46,
    ),
    "6.12/46": Era(
        "6.12/46",
        (6, 12),
        ("ZRAM_SAME", "ZRAM_WB", "ZRAM_UNDER_WB", "ZRAM_HUGE", "ZRAM_IDLE") + _PRIO,
        13,
        "uint_lock",
        True,
        "index",
        "comp_algs",
        kernel.OBJ_V2_46,
    ),
    "7.x": Era(
        "7.x",
        (7, 3),
        _NEW_FLAGS + _PRIO,
        13,
        "attr",
        True,
        "__folio_index",
        "comp_algs",
        kernel.OBJ_V3,
    ),
}


def _base(name):
    return {"kind": "base", "name": name}


def _ptr(subtype):
    return {"kind": "pointer", "subtype": subtype}


def _struct(name):
    return {"kind": "struct", "name": name}


def _array(count, subtype):
    return {"kind": "array", "count": count, "subtype": subtype}


def _bitfield(position, length, base="unsigned int"):
    return {
        "kind": "bitfield",
        "bit_position": position,
        "bit_length": length,
        "type": _base(base),
    }


def _field(offset, type_, anonymous=False):
    result = {"offset": offset, "type": type_}
    if anonymous:
        result["anonymous"] = True
    return result


UL = _base("long unsigned int")


def build_isf(
    era: Era,
    symbols: Dict[str, Tuple[int, dict]],
    comp_algs_count: int = 4,
    extra_types: Optional[Dict[str, dict]] = None,
    constant_data: Optional[Dict[str, bytes]] = None,
    extra_enums: Optional[Dict[str, dict]] = None,
) -> dict:
    """ISF for one era. ``symbols`` maps name to (address, type).

    ``extra_types`` are added to (or replace) the era's user types; ``constant_data`` gives a
    symbol's ``constant_data`` (as dwarf2json stores ``linux_banner``).
    """
    base_types = {
        "long unsigned int": {
            "kind": "int",
            "size": 8,
            "signed": False,
            "endian": "little",
        },
        "long long unsigned int": {
            "kind": "int",
            "size": 8,
            "signed": False,
            "endian": "little",
        },
        "long int": {"kind": "int", "size": 8, "signed": True, "endian": "little"},
        "unsigned int": {"kind": "int", "size": 4, "signed": False, "endian": "little"},
        "int": {"kind": "int", "size": 4, "signed": True, "endian": "little"},
        "short int": {"kind": "int", "size": 2, "signed": True, "endian": "little"},
        "signed char": {"kind": "char", "size": 1, "signed": True, "endian": "little"},
        "char": {"kind": "char", "size": 1, "signed": True, "endian": "little"},
        "unsigned char": {
            "kind": "char",
            "size": 1,
            "signed": False,
            "endian": "little",
        },
        "pointer": {"kind": "int", "size": 8, "signed": False, "endian": "little"},
        "void": {"kind": "void", "size": 0, "signed": False, "endian": "little"},
    }
    page_fields = {
        "flags": _field(0, UL),
        era.next_field: _field(32, UL),
        "private": _field(40, UL),
    }
    if era.name == "5.15":
        page_fields["freelist"] = _field(32, _ptr(_base("void")))

    zspage_fields = {}
    bit = 0
    if era.zspage_huge:
        zspage_fields["huge"] = _field(0, _bitfield(0, 1))
        bit = 1
    zspage_fields["fullness"] = _field(0, _bitfield(bit, 4))
    zspage_fields["class"] = _field(0, _bitfield(bit + 4, 9))
    zspage_fields["magic"] = _field(0, _bitfield(bit + 13, 8))
    zspage_fields.update(
        {
            "inuse": _field(4, _base("unsigned int")),
            "freeobj": _field(8, _base("unsigned int")),
            "first_page": _field(16, _ptr(_struct("page"))),
        }
    )

    user_types = {
        "page": {"kind": "struct", "size": PAGE_STRUCT_SIZE, "fields": page_fields},
        "zspage": {"kind": "struct", "size": 56, "fields": zspage_fields},
        "size_class": {
            "kind": "struct",
            "size": 320,
            "fields": {
                "size": _field(192, _base("int")),
                "objs_per_zspage": _field(196, _base("int")),
                "pages_per_zspage": _field(200, _base("int")),
                "index": _field(204, _base("unsigned int")),
            },
        },
        "zs_pool": {
            "kind": "struct",
            "size": 2128,
            "fields": {
                "name": _field(0, _ptr(_base("char"))),
                "size_class": _field(8, _array(255, _ptr(_struct("size_class")))),
            },
        },
        "gendisk": {
            "kind": "struct",
            "size": 744,
            "fields": {
                "disk_name": _field(12, _array(32, _base("char"))),
                "private_data": _field(88, _ptr(_base("void"))),
            },
        },
        "block_device": {
            "kind": "struct",
            "size": 992,
            "fields": {"bd_disk": _field(16, _ptr(_struct("gendisk")))},
        },
        "swap_info_struct": {
            "kind": "struct",
            "size": 280,
            "fields": {
                "flags": _field(16, UL),
                "prio": _field(24, _base("short int")),
                "type": _field(72, _base("signed char")),
                "max": _field(76, _base("unsigned int")),
                "pages": _field(120, _base("unsigned int")),
                "inuse_pages": _field(124, _base("unsigned int")),
                "cluster_info": _field(96, _ptr(_struct("swap_cluster_info"))),
                "bdev": _field(168, _ptr(_struct("block_device"))),
                "swap_file": _field(176, _ptr(_struct("file"))),
            },
        },
        "file": {"kind": "struct", "size": 8, "fields": {}},
        "address_space": {
            "kind": "struct",
            "size": 192,
            "fields": {"i_pages": _field(8, _struct("xarray"))},
        },
        "xarray": {
            "kind": "struct",
            "size": 16,
            "fields": {"xa_head": _field(8, _ptr(_base("void")))},
        },
        "xa_node": {
            "kind": "struct",
            "size": 576,
            "fields": {
                "shift": _field(0, _base("unsigned char")),
                "array": _field(16, _ptr(_struct("xarray"))),
                "slots": _field(40, _array(64, _ptr(_base("void")))),
            },
        },
    }
    zram_fields = {
        "table": _field(0, _ptr(_struct("zram_table_entry"))),
        "mem_pool": _field(8, _ptr(_struct("zs_pool"))),
        "disk": _field(24, _ptr(_struct("gendisk"))),
        "disksize": _field(192, _base("long long unsigned int")),
    }
    if era.algs == "comp_algs":
        zram_fields["comp_algs"] = _field(
            200, _array(comp_algs_count, _ptr(_base("char")))
        )
    else:
        zram_fields["compressor"] = _field(200, _array(128, _base("char")))
    user_types["zram"] = {"kind": "struct", "size": 344, "fields": zram_fields}

    if era.entry == "union_ul":
        user_types["zram_entry_union"] = {
            "kind": "union",
            "size": 8,
            "fields": {"handle": _field(0, UL), "element": _field(0, UL)},
        }
        entry = {
            "unnamed_field_0": _field(
                0, {"kind": "union", "name": "zram_entry_union"}, True
            ),
            "flags": _field(8, UL),
        }
        entry_size = 16
    elif era.entry == "uint_lock":
        user_types["zram_entry_union"] = {
            "kind": "union",
            "size": 8,
            "fields": {"handle": _field(0, UL), "element": _field(0, UL)},
        }
        entry = {
            "unnamed_field_0": _field(
                0, {"kind": "union", "name": "zram_entry_union"}, True
            ),
            "flags": _field(8, _base("unsigned int")),
        }
        entry_size = 16
    elif era.entry == "handle_uint":
        entry = {"handle": _field(0, UL), "flags": _field(8, _base("unsigned int"))}
        entry_size = 16
    elif era.entry == "handle_ul":
        entry = {"handle": _field(0, UL), "flags": _field(8, UL)}
        entry_size = 16
    else:
        user_types["attr"] = {
            "kind": "struct",
            "size": 8,
            "fields": {
                "flags": _field(0, _base("unsigned int")),
                "ac_time": _field(4, _base("unsigned int")),
            },
        }
        user_types["zram_entry_lock_union"] = {
            "kind": "union",
            "size": 8,
            "fields": {"__lock": _field(0, UL), "attr": _field(0, _struct("attr"))},
        }
        entry = {
            "handle": _field(0, UL),
            "unnamed_field_0": _field(
                8, {"kind": "union", "name": "zram_entry_lock_union"}, True
            ),
        }
        entry_size = 16
    user_types["zram_table_entry"] = {
        "kind": "struct",
        "size": entry_size,
        "fields": entry,
    }

    user_types.update(extra_types or {})
    constants = {name: era.flag_shift + i for i, name in enumerate(era.flags)}
    constants["__NR_ZRAM_PAGEFLAGS"] = era.flag_shift + len(era.flags)
    enums = {
        "zram_pageflags": {"size": 4, "base": "unsigned int", "constants": constants}
    }
    enums.update(extra_enums or {})
    return {
        "metadata": {
            "format": "6.2.0",
            "producer": {"name": "zram-vol3-tests", "version": "0.1.0"},
        },
        "base_types": base_types,
        "user_types": user_types,
        "enums": enums,
        "symbols": {
            name: _symbol(address, type_, (constant_data or {}).get(name))
            for name, (address, type_) in symbols.items()
        },
    }


def _symbol(address: int, type_: dict, constant: Optional[bytes]) -> dict:
    result = {"address": address, "type": type_}
    if constant is not None:
        result["constant_data"] = base64.b64encode(constant).decode()
    return result


class Machine:
    """Physical memory plus kernel page tables; everything is written before layers are built."""

    def __init__(self, era: Era, phys_pages: int = 1024) -> None:
        self.era = era
        self.phys = bytearray(phys_pages * PAGE)
        self.phys_pages = phys_pages
        self._next_pfn = 1
        self.pml4 = self.alloc_pfn()
        self._heap_pfn = None
        self._heap_used = PAGE
        # Map the whole physical range at the direct map and the struct page array at vmemmap.
        for pfn in range(phys_pages):
            self.map(self.pml4, DIRECT_MAP + pfn * PAGE, pfn, PTE_FLAGS)
        vmemmap_pages = phys_pages * PAGE_STRUCT_SIZE // PAGE
        for i in range(vmemmap_pages):
            self.map(self.pml4, VMEMMAP + i * PAGE, self.alloc_pfn(), PTE_FLAGS)
        self.symbols: Dict[str, Tuple[int, dict]] = {}
        self.extra_types: Dict[str, dict] = {}
        self.extra_enums: Dict[str, dict] = {}
        self.constant_data: Dict[str, bytes] = {}

    # Physical memory and paging

    def alloc_pfn(self) -> int:
        pfn = self._next_pfn
        self._next_pfn += 1
        if pfn >= self.phys_pages:
            raise MemoryError("synthetic machine out of pages")
        return pfn

    def _entry(self, table_pfn: int, index: int) -> int:
        return struct.unpack_from("<Q", self.phys, table_pfn * PAGE + index * 8)[0]

    def _set_entry(self, table_pfn: int, index: int, value: int) -> None:
        struct.pack_into("<Q", self.phys, table_pfn * PAGE + index * 8, value)

    def _leaf_table(self, pml4: int, va: int) -> Tuple[int, int]:
        table = pml4
        for shift in (39, 30, 21):
            index = (va >> shift) & 0x1FF
            entry = self._entry(table, index)
            if not entry & 1:
                new = self.alloc_pfn()
                self._set_entry(table, index, (new << 12) | USER_PTE_FLAGS)
                entry = self._entry(table, index)
            table = (entry >> 12) & ((1 << 40) - 1)
        return table, (va >> 12) & 0x1FF

    def map(self, pml4: int, va: int, pfn: int, flags: int = PTE_FLAGS) -> None:
        table, index = self._leaf_table(pml4, va)
        self._set_entry(table, index, (pfn << 12) | flags)

    def set_pte(self, pml4: int, va: int, value: int) -> None:
        table, index = self._leaf_table(pml4, va)
        self._set_entry(table, index, value)

    def new_address_space(self) -> int:
        """A process PML4 sharing the kernel half (entries 256..511)."""
        pml4 = self.alloc_pfn()
        start = self.pml4 * PAGE + 256 * 8
        self.phys[pml4 * PAGE + 256 * 8 : pml4 * PAGE + PAGE] = self.phys[
            start : start + 256 * 8
        ]
        return pml4

    # Kernel virtual memory (direct map)

    @staticmethod
    def kva(pfn: int, offset: int = 0) -> int:
        return DIRECT_MAP + pfn * PAGE + offset

    def _phys_of(self, va: int) -> int:
        if DIRECT_MAP <= va < DIRECT_MAP + len(self.phys):
            return va - DIRECT_MAP
        if VMEMMAP <= va < VMEMMAP + self.phys_pages * PAGE_STRUCT_SIZE:
            table, index = self._leaf_table(self.pml4, va)
            pfn = self._entry(table, index) >> 12
            return pfn * PAGE + (va & 0xFFF)
        raise ValueError(f"address 0x{va:x} not in the synthetic kernel")

    def write(self, va: int, data: bytes) -> None:
        start = self._phys_of(va)
        self.phys[start : start + len(data)] = data

    def write_u64(self, va: int, value: int) -> None:
        self.write(va, struct.pack("<Q", value & ((1 << 64) - 1)))

    def write_u32(self, va: int, value: int) -> None:
        self.write(va, struct.pack("<I", value & 0xFFFFFFFF))

    def kalloc(self, size: int, align: int = 16) -> int:
        """Bump allocator in the direct map (never crosses a page for sizes up to a page)."""
        self._heap_used = (self._heap_used + align - 1) // align * align
        if self._heap_pfn is None or self._heap_used + size > PAGE:
            self._heap_pfn = self.alloc_pfn()
            self._heap_used = 0
        address = self.kva(self._heap_pfn, self._heap_used)
        self._heap_used += size
        return address

    def kstring(self, text: str) -> int:
        address = self.kalloc(len(text) + 1)
        self.write(address, text.encode() + b"\0")
        return address

    def page_struct(self, pfn: int) -> int:
        return VMEMMAP + pfn * PAGE_STRUCT_SIZE

    def write_phys(self, pfn: int, offset: int, data: bytes) -> None:
        start = pfn * PAGE + offset
        self.phys[start : start + len(data)] = data

    # Volatility objects

    def build(
        self, banner: str = None, file_backed: bool = False
    ) -> Tuple[contexts.Context, str, str]:
        """Returns (context, kernel layer name, symbol table name).

        ``file_backed`` puts physical memory in a temporary file (a ``FileLayer``), so a saved
        configuration can rebuild every layer.
        """
        context = contexts.Context()
        if file_backed:
            handle, path = tempfile.mkstemp(suffix=".raw")
            with os.fdopen(handle, "wb") as out:
                out.write(bytes(self.phys))
            self._memory_path = path
            context.config["memory.location"] = "file:" + _pathname2url(path)
            memory = physical.FileLayer(context, "memory", "memory")
        else:
            memory = physical.BufferDataLayer(
                context, "memory", "memory", bytes(self.phys)
            )
        context.add_layer(memory)
        context.config["kernel.memory_layer"] = "memory"
        context.config["kernel.page_map_offset"] = self.pml4 * PAGE
        context.config["kernel.kernel_banner"] = banner or (
            f"Linux version {self.era.version[0]}.{self.era.version[1]}.0-synthetic (zram-vol3 tests)"
        )
        context.add_layer(
            intel.LinuxIntel32e(context, "kernel", "kernel", metadata={"os": "Linux"})
        )
        isf = build_isf(
            self.era,
            self.symbols,
            extra_types=self.extra_types,
            constant_data=self.constant_data,
            extra_enums=self.extra_enums,
        )
        handle, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(handle, "w") as out:
            json.dump(isf, out)
        url = "file:" + _pathname2url(path)
        table = intermed.IntermediateSymbolTable(context, "symtab", "kernelsyms", url)
        context.symbol_space.append(table)
        self._isf_path = path
        return context, "kernel", "kernelsyms"


def _pathname2url(path: str) -> str:
    from urllib.request import pathname2url

    return pathname2url(os.path.abspath(path))


# zsmalloc / zram population


@dataclasses.dataclass
class StoredSlot:
    index: int
    kind: str
    expected: Optional[bytes]


class ZramBuilder:
    """Populates a zs_pool, size classes, zspages and a zram table on a :class:`Machine`."""

    def __init__(
        self, machine: Machine, num_slots: int = 32, algorithms=("lzo-rle", "lz4")
    ) -> None:
        self.m = machine
        self.era = machine.era
        self.pool = machine.kalloc(2128)
        self.classes: Dict[int, int] = {}
        self.num_slots = num_slots
        self.table = machine.kalloc(16 * num_slots) if 16 * num_slots <= PAGE else None
        if self.table is None:
            raise ValueError("table too large for the test allocator")
        self.zram = machine.kalloc(344)
        self.gendisk = machine.kalloc(744)
        m = machine
        m.write_u64(self.zram + 0, self.table)
        m.write_u64(self.zram + 8, self.pool)
        m.write_u64(self.zram + 24, self.gendisk)
        m.write_u64(self.zram + 192, num_slots * PAGE)
        if self.era.algs == "comp_algs":
            for i, name in enumerate(algorithms):
                m.write_u64(self.zram + 200 + 8 * i, m.kstring(name))
        else:
            m.write(self.zram + 200, algorithms[0].encode() + b"\0")
        m.write(self.gendisk + 12, b"zram0\0")
        m.write_u64(self.gendisk + 88, self.zram)
        self.algorithms = list(algorithms)
        self.slots: List[StoredSlot] = []

    def flag(self, name: str) -> int:
        return 1 << (self.era.flag_shift + self.era.flags.index(name))

    def size_class(self, index: int, size: int, objs: int, pages: int) -> int:
        if index not in self.classes:
            address = self.m.kalloc(320)
            self.m.write_u32(address + 192, size)
            self.m.write_u32(address + 196, objs)
            self.m.write_u32(address + 200, pages)
            self.m.write_u32(address + 204, index)
            self.m.write_u64(self.pool + 8 + 8 * index, address)
            self.classes[index] = address
        return self.classes[index]

    def zspage(self, class_index: int, pages: List[int], huge: bool) -> int:
        address = self.m.kalloc(56)
        bit = 1 if self.era.zspage_huge else 0
        word = (class_index << (bit + 4)) | (kernel.ZSPAGE_MAGIC << (bit + 13))
        if huge and self.era.zspage_huge:
            word |= 1
        self.m.write_u32(address, word)
        self.m.write_u64(address + 16, self.m.page_struct(pages[0]))
        for i, pfn in enumerate(pages):
            page = self.m.page_struct(pfn)
            self.m.write_u64(page + 40, address)
            following = self.m.page_struct(pages[i + 1]) if i + 1 < len(pages) else 0
            self.m.write_u64(page + 32, following)
        return address

    def handle(self, pfn: int, index: int, class_index: int) -> int:
        handle = self.m.kalloc(8, align=8)
        self.m.write_u64(handle, self.era.encoding.encode(pfn, index, class_index))
        return handle

    def entry(self, slot: int, handle: int, flags: int) -> None:
        address = self.table + 16 * slot
        self.m.write_u64(address, handle)
        if self.era.entry in ("uint_lock", "handle_uint", "attr"):
            self.m.write_u32(address + 8, flags)
        else:
            self.m.write_u64(address + 8, flags)

    def store_object(
        self,
        slot: int,
        payload: bytes,
        class_index: int,
        pages_per_zspage: int,
        index: int,
        priority: int = 0,
        header_ok: bool = True,
    ) -> dict:
        """Stores ``payload`` as object ``index`` of a fresh zspage; pages are non-adjacent."""
        size = 32 + class_index * 16
        objs = pages_per_zspage * PAGE // size
        self.size_class(class_index, size, objs, pages_per_zspage)
        pages = []
        for _ in range(pages_per_zspage):
            pages.append(self.m.alloc_pfn())
            self.m.alloc_pfn()  # a gap so zspage pages are not physically contiguous
        self.zspage(class_index, pages, huge=False)
        start = size * index
        page_number, offset = divmod(start, PAGE)
        handle = self.handle(pages[page_number], index, class_index)
        tag = handle | kernel.OBJ_ALLOCATED_TAG if header_ok else (handle + 8) | 1
        blob = struct.pack("<Q", tag) + payload
        first = min(len(blob), PAGE - offset)
        self.m.write_phys(pages[page_number], offset, blob[:first])
        if first < len(blob):
            self.m.write_phys(pages[page_number + 1], 0, blob[first:])
        flags = len(payload)
        if priority:
            flags |= priority << (
                self.era.flag_shift + self.era.flags.index("ZRAM_COMP_PRIORITY_BIT1")
            )
        self.entry(slot, handle, flags)
        return {
            "handle": handle,
            "pages": pages,
            "offset": offset,
            "spans": first < len(blob),
        }

    def store_huge(self, slot: int, page_data: bytes) -> None:
        class_index = (PAGE - 32) // 16
        self.size_class(class_index, PAGE, 1, 1)
        pfn = self.m.alloc_pfn()
        self.zspage(class_index, [pfn], huge=True)
        handle = self.handle(pfn, 0, class_index)
        self.m.write_u64(
            self.m.page_struct(pfn) + 32, handle | kernel.OBJ_ALLOCATED_TAG
        )
        self.m.write_phys(pfn, 0, page_data)
        self.entry(slot, handle, PAGE | self.flag("ZRAM_HUGE"))

    def store_same(self, slot: int, element: int) -> None:
        self.entry(slot, element, self.flag("ZRAM_SAME"))

    def store_written_back(self, slot: int, block: int) -> None:
        self.entry(slot, block, self.flag("ZRAM_WB"))


def class_for(length: int) -> int:
    """Smallest size class index whose size holds ``length`` payload bytes plus the header."""
    return max(0, (length + kernel.ZS_HANDLE_SIZE - 32 + 15) // 16)


def add_swap_areas(
    m: Machine,
    z: Optional[ZramBuilder],
    disk_swap: bool = True,
    swap_info_count: int = 23,
) -> Dict[str, int]:
    """swap_info[0] = the zram device (if any), swap_info[1] = a disk partition "vda2".

    Also defines the ``swap_info``, ``nr_swapfiles`` and ``vmemmap_base`` symbols.
    ``swap_info_count`` 0 gives ``swap_info`` the unsized type dwarf2json emits for Ubuntu 7.0
    and Debian 6.1 (``extern struct swap_info_struct *swap_info[]``).
    """
    table = m.kalloc(8 * 23)
    count = m.kalloc(4)
    vmemmap = m.kalloc(8)
    m.write_u64(vmemmap, VMEMMAP)
    areas = {}

    def area(swap_type: int, gendisk: int, pages: int) -> int:
        info = m.kalloc(280)
        bdev = m.kalloc(992)
        m.write_u64(bdev + 16, gendisk)
        m.write_u64(info + 16, 0x3)  # SWP_USED | SWP_WRITEOK
        m.write(
            info + 24, (-2 if swap_type else 100).to_bytes(2, "little", signed=True)
        )
        m.write(info + 72, bytes([swap_type]))
        m.write_u32(info + 76, pages)
        m.write_u32(info + 120, pages - 1)
        m.write_u32(info + 124, 5)
        m.write_u64(info + 168, bdev)
        m.write_u64(table + 8 * swap_type, info)
        return info

    used = 0
    if z is not None:
        areas["zram"] = area(0, z.gendisk, z.num_slots)
        used = 1
    if disk_swap:
        disk = m.kalloc(744)
        m.write(disk + 12, b"vda2\0")
        areas["disk"] = area(used, disk, 1024)
        used += 1
    m.write_u32(count, used)
    swap_type = _ptr(_struct("swap_info_struct"))
    m.symbols["swap_info"] = (table, _array(swap_info_count, swap_type))
    m.symbols["nr_swapfiles"] = (count, _base("unsigned int"))
    m.symbols["vmemmap_base"] = (vmemmap, UL)
    return areas


# enum pageflags as in the 6.8 ISF (PG_uptodate 3).
PAGEFLAGS = {"PG_locked": 0, "PG_writeback": 1, "PG_uptodate": 3, "PG_head": 6}


def set_folio_flags(m: Machine, folio: int, uptodate: bool = True) -> None:
    """Puts ``enum pageflags`` in the ISF and writes ``folio->flags`` (PG_uptodate or not)."""
    m.extra_enums["pageflags"] = {
        "size": 4,
        "base": "unsigned int",
        "constants": PAGEFLAGS,
    }
    m.write_u64(folio, (1 << PAGEFLAGS["PG_uptodate"]) if uptodate else 0)


def add_swap_cache(
    m: Machine,
    swap_type: int,
    pages: Dict[int, int],
    shadows=(),
    folios=None,
    not_uptodate=(),
    raw_entries=None,
) -> int:
    """swapper_spaces[swap_type][0].i_pages holds ``pages`` {swap offset: pfn} and value entries.

    The XArray has two levels (a shift-6 head node and shift-0 leaves) so the walk descends.
    Offsets must be below 16384 (one address space). Folios at offsets in ``not_uptodate`` have
    ``PG_uptodate`` clear; ``raw_entries`` {offset: word} are stored as given (internal entries).
    Returns the head node's address.
    """
    spaces_table = m.kalloc(8 * 23)
    space = m.kalloc(192)
    m.write_u64(spaces_table + 8 * swap_type, space)
    top = m.kalloc(576)
    m.write(top, bytes([6]))
    leaves = {}
    entries = {offset: m.page_struct(pfn) for offset, pfn in pages.items()}
    entries.update({offset: (offset << 1) | 1 for offset in shadows})
    heads = {}
    # A large folio (first offset -> (head pfn, pages)) is stored at every index it covers.
    for first, (head_pfn, count) in (folios or {}).items():
        for i in range(count):
            entries[first + i] = m.page_struct(head_pfn)
        heads[m.page_struct(head_pfn)] = first
    entries.update(raw_entries or {})
    for offset, value in entries.items():
        chunk = offset >> 6
        if chunk not in leaves:
            leaf = m.kalloc(576)
            m.write(leaf, bytes([0]))
            m.write_u64(top + 40 + 8 * chunk, leaf + 2)
            leaves[chunk] = leaf
        m.write_u64(leaves[chunk] + 40 + 8 * (offset & 63), value)
        if value & 3 == 0:
            # folio->swap (page->private): the generic swp_entry_t of the folio's first page.
            m.write_u64(value + 40, (swap_type << 58) | heads.get(value, offset))
            set_folio_flags(m, value, offset not in not_uptodate)
    m.write_u64(space + 8 + 8, top + 2)
    m.symbols["swapper_spaces"] = (
        spaces_table,
        _array(0, _ptr(_struct("address_space"))),
    )
    return top


SWP_TB_BAD = ((1 << 64) - 1) & ~0b111


def add_swap_table(
    m: Machine,
    info: int,
    swap_type: int,
    max_pages: int,
    pages: Dict[int, int],
    shadows=(),
    folios=None,
    cluster_slots: int = 512,
    isf_cluster_slots: Optional[int] = 512,
    folio_swap_type: Optional[int] = None,
    pfn_entries: bool = False,
    not_uptodate=(),
    bad=(),
) -> None:
    """The 6.18+ swap table: ``info->cluster_info[offset / C].table[offset % C]``.

    ``pages`` {swap offset: pfn} become folio pointers, ``shadows`` value entries; ``folios``
    {first offset: (head pfn, pages)} are large folios stored at every offset they cover. Each
    cluster that holds nothing keeps a NULL table. ``isf_cluster_slots`` None leaves
    ``struct swap_table`` out of the ISF (SWAPFILE_CLUSTER then unknown). ``folio_swap_type``
    writes a different type into ``folio->swap`` (a stale or foreign entry). ``pfn_entries``
    stores folios in the 7.1+ format (``PFN << 2 | 0b10`` with a swap count of 1 in the top 4
    bits, shadows with a count too); offsets in ``bad`` hold ``SWP_TB_BAD``.
    """
    clusters = (max_pages + cluster_slots - 1) // cluster_slots
    cluster_info = m.kalloc(32 * clusters) if 32 * clusters <= PAGE else None
    if cluster_info is None:
        raise ValueError("too many clusters for the synthetic allocator")
    m.write_u64(info + 96, cluster_info)
    entries = {offset: m.page_struct(pfn) for offset, pfn in pages.items()}
    entries.update({offset: (offset << 1) | 1 for offset in shadows})
    heads = {}
    for first, (head_pfn, count) in (folios or {}).items():
        for i in range(count):
            entries[first + i] = m.page_struct(head_pfn)
        heads[m.page_struct(head_pfn)] = first
    entries.update({offset: SWP_TB_BAD for offset in bad})
    tables = {}
    for offset, value in entries.items():
        cluster = offset // cluster_slots
        if cluster not in tables:
            table_pfn = m.alloc_pfn()
            table = m.kva(table_pfn)
            if cluster_slots * 8 > PAGE:
                raise ValueError("a swap table is at most one page")
            m.write_u64(cluster_info + 32 * cluster + 8, table)
            tables[cluster] = table
        stored = value
        if value & 7 == 0 and value != SWP_TB_BAD:
            entry_type = swap_type if folio_swap_type is None else folio_swap_type
            m.write_u64(value + 40, (entry_type << 58) | heads.get(value, offset))
            set_folio_flags(m, value, offset not in not_uptodate)
            if pfn_entries:
                pfn = (value - VMEMMAP) // PAGE_STRUCT_SIZE
                stored = (1 << 60) | (pfn << 2) | 0b10
        elif pfn_entries and value & 1:
            stored = (1 << 60) | value
        m.write_u64(tables[cluster] + 8 * (offset % cluster_slots), stored)
    m.extra_types["swap_cluster_info"] = {
        "kind": "struct",
        "size": 32,
        "fields": {
            "count": _field(4, _base("short int")),
            "table": _field(8, _ptr(_base("long unsigned int"))),
        },
    }
    if isf_cluster_slots is not None:
        m.extra_types["swap_table"] = {
            "kind": "struct",
            "size": 8 * isf_cluster_slots,
            "fields": {"entries": _field(0, _array(isf_cluster_slots, UL))},
        }


# XArray internal entries (include/linux/xarray.h): XA_RETRY_ENTRY, XA_ZERO_ENTRY.
RETRY_ENTRY = (256 << 2) | 2
ZERO_ENTRY = (257 << 2) | 2
